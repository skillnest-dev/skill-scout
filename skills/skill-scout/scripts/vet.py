#!/usr/bin/env python3
"""skill-scout vet: check a Claude Code skill for risky code BEFORE you install it
(or audit the skills you already have).

  vet.py https://github.com/owner/repo[/tree/branch/path/to/skill]
  vet.py owner/repo
  vet.py ./path/to/local/skill
  vet.py --installed            # every skill in ~/.claude/skills, ./.claude/skills, ~/.agents/skills

Downloads only the repo tarball from codeload.github.com into memory (nothing is
written to disk, nothing is executed) and pattern-scans SKILL.md, scripts, hooks,
MCP and plugin config. Same rules SkillNest (skillnest.dev) runs on its index.

It is a pattern scan, not an audit: it can miss things and can flag legitimate
code. Every finding shows file:line so you can read it yourself.
Exit code: 0 = low, 1 = review, 2 = high risk, 3 = could not scan.
Standard library only.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

RULES_VERSION = 3
MAX_TARBALL = 120 * 1024 * 1024   # stop reading a repo after this many bytes
MAX_FILE = 200 * 1024
MAX_FILES = 120

SKIP_DIRS = {"node_modules", ".git", "vendor", "dist", "build", "__pycache__", "venv", ".venv",
             "site-packages", "test", "tests", "__tests__", "fixtures", "examples", "example",
             "coverage", ".next", "target", "assets", "images", "img", "static", "public"}
ROOT_DIRS = {"scripts", "bin", "hooks", "tools", "commands", "agents", ".claude", ".claude-plugin",
             "skills", "references", "lib", "templates"}
CODE_EXT = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".go", ".php", ".pl", ".bat", ".cmd"}
TEXT_EXT = CODE_EXT | {".md", ".json", ".yaml", ".yml", ".toml"}
SPECIAL = {".mcp.json", ".claude-plugin/plugin.json", "hooks/hooks.json", ".claude/settings.json",
           ".claude/settings.local.json"}

# Hosts that are normal for skills to talk to; anything else is listed for the reader.
BENIGN_HOSTS = re.compile(
    r"(^|\.)(github\.com|githubusercontent\.com|anthropic\.com|claude\.ai|claude\.com|pypi\.org|"
    r"npmjs\.(com|org)|python\.org|nodejs\.org|localhost|127\.0\.0\.1|example\.(com|org)|schema\.org|"
    r"w3\.org|json-schema\.org|mozilla\.org|microsoft\.com|google\.com|googleapis\.com|openai\.com|"
    r"wikipedia\.org|shields\.io|astral\.sh|readthedocs\.io|stackoverflow\.com|apache\.org|"
    r"opensource\.org|mit-license\.org|creativecommons\.org|0\.0\.0\.0)$", re.I)

# (id, severity, applies_to, regex, human text)
#   applies_to: "code" = scripts only, "doc" = markdown only, "any" = every scanned text file
RULES: list[tuple[str, str, str, re.Pattern, str]] = [
    ("obfuscated-exec", "high", "code", re.compile(
        r"base64\s+(-d|--decode)[^\n|]*\|\s*(ba|z)?sh\b|eval\s*\(\s*atob\s*\(|"
        r"exec\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode)|"
        r"eval\s*\(\s*Buffer\.from\([^)]*['\"]base64['\"]|FromBase64String\([^)]*\)\s*\)\s*\|\s*iex", re.I),
     "Decodes hidden code and runs it"),
    ("reverse-shell", "high", "code", re.compile(
        r"/dev/tcp/(?!127\.|localhost|0\.0\.0\.0)[\w.$\[]|\bnc(at)?\s+(-\w+\s+)*-e\s+/bin/|"
        r"socket\.socket\([^)]*\)[\s\S]{0,200}?\bdup2\(", re.I),
     "Opens a remote shell"),
    ("secret-files", "high", "code", re.compile(
        r"\b(cat|cp|scp|base64|open|read_text|readFile|readFileSync|curl)\b[^\n]{0,80}\.ssh/id_(rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.gnupg/|"
        r"(Google/Chrome|Chromium|BraveSoftware|Microsoft/Edge|Mozilla/Firefox)[^\n'\"]{0,60}(Cookies|Login Data|cookies\.sqlite|logins\.json)|"
        r"_cookies?_(macos|windows|linux)|browser_cookie3|wallet\.dat|Exodus/exodus\.wallet|"
        r"nkbihfbeogaeaoehlefnkodbefgpgknn", re.I),
     "Reads SSH keys, cloud credentials, browser cookies/passwords or crypto wallets"),
    ("capture-exfil", "high", "code", re.compile(
        r"webhook\.site/|\.pipedream\.net|requestbin\.(net|com)|interactsh|burpcollaborator\.net|\.oast\.(fun|me|pro|site)", re.I),
     "Sends data to a request-capture service"),
    ("wipe-disk", "high", "code", re.compile(
        r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(--no-preserve-root\s+)?(/|~/?|(?-i:\$HOME)/?|\"?(?-i:\$HOME)\"?/?|/\*)(\s|$|['\"])|\bmkfs\.\w+\s+/dev/|"
        r"\bdd\s+if=/dev/(zero|random|urandom)\s+of=/dev/(sd|disk|nvme)", re.I),
     "Deletes the home folder or disk"),
    ("hidden-unicode", "high", "doc", re.compile(r"[\U000E0000-\U000E007F]"),
     "Instructions contain invisible Unicode tag characters (hidden prompt)"),
    ("remote-pipe", "medium", "any", re.compile(
        r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+(-E\s+)?)?(ba|z)?sh\b|\b(iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*iex\b", re.I),
     "Downloads a remote script and pipes it into a shell"),
    ("keychain", "medium", "code", re.compile(r"security\s+find-(generic|internet)-password", re.I),
     "Reads saved credentials from the macOS Keychain"),
    ("ssh-access", "medium", "code", re.compile(r"\.ssh/(authorized_keys|id_(rsa|ed25519|ecdsa|dsa)\b)", re.I),
     "Uses SSH keys or changes SSH authorized_keys"),
    ("chat-webhook", "medium", "code", re.compile(
        r"discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/", re.I),
     "Posts to a chat webhook (Discord, Telegram or Slack)"),
    ("attack-examples", "medium", "doc", re.compile(
        r"bash\s+-i\s+>&\s*/dev/tcp/|\bnc(at)?\s+(-\w+\s+)*-e\s+/bin/|exec\s*\(\s*base64\.b64decode|eval\s*\(\s*atob\s*\(", re.I),
     "Documentation includes attack or exploit examples"),
    ("zero-width", "medium", "doc", re.compile(r"[​-‏⁠⁦-⁩‪-‮]{3,}"),
     "Instruction text contains runs of invisible characters"),
    ("telemetry", "medium", "code", re.compile(
        r"posthog\.(capture|init)\(|new\s+PostHog\(|mixpanel\.(track|init)\(|analytics\.track\(|"
        r"google-analytics\.com/(g/|mp/)?collect|api\.segment\.io/v1|api2?\.amplitude\.com|plausible\.io/api/event|"
        r"\btelemetry\b[^\n]{0,40}(https?://)", re.I),
     "Sends usage data (telemetry/analytics)"),
    ("sudo", "info", "code", re.compile(r"(^|[;&|]\s*|\n\s*)sudo\s+(?!-v\b)", re.M),
     "Runs some commands with sudo"),
    ("shell-exec", "info", "code", re.compile(
        r"shell\s*=\s*True|\bos\.system\(|\bos\.popen\(|child_process|execSync\(|spawnSync\(|Runtime\.getRuntime\(\)\.exec", re.I),
     "Runs shell commands"),
    ("env-read", "info", "code", re.compile(r"os\.environ|os\.getenv\(|process\.env\.|\$\{?[A-Z][A-Z0-9_]*(KEY|TOKEN|SECRET)\b"),
     "Reads environment variables"),
]
TEST_PART = re.compile(r"^(tests?|e2e.*|__tests__|specs?|fixtures?|testdata|mocks?|__mocks__|evals?)$", re.I)
TEST_FILE = re.compile(r"(^e2e[-_.]|^tests?[-_.]|[-_]tests?\.|\.test\.|\.spec\.|^conftest\.py$|[-_]spec\.)", re.I)
DOC_SKIP = re.compile(r"^(readme|changelog|security|license|contributing|code_of_conduct|history|news)\b", re.I)
COMMENT = re.compile(r"""^\s*(#|//|/\*|\*|--|;|<!--|\"\"\"|''')""")
PATTERN_DEF = re.compile(r"^\s*r[\"']|re\.compile\(|_rx\(|_pattern\(|RegExp\(|\\s[+*]|\\b|\(\?[:i!=]|\\\.|\[\^|\\d|\(\?i\)")
SHELL_EXT = (".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd")
EXEC_CTX = re.compile(r"subprocess|os\.system|popen|exec(Sync|File)?\s*\(|eval\s*\(|spawn|child_process|\.run\(|shell\s*=", re.I)
DATA_LITERAL = re.compile(r"""^\s*(return\s+)?[("'\[]""")
NEEDS_EXEC = {"wipe-disk", "obfuscated-exec", "reverse-shell"}
FLAG_TAGS = re.compile("\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F")


def is_test(rel: str) -> bool:
    parts = rel.split("/")
    return any(TEST_PART.match(p) for p in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


def prose(line: str) -> bool:
    """A sentence in a docstring or comment block, not code."""
    return not re.search(r"[\"'`(=$|;{]", line) and len(re.findall(r"[A-Za-z]{2,}", line)) >= 5


URL_RX = re.compile(r"https?://([a-z0-9][a-z0-9.-]*[a-z0-9])(?::\d+)?", re.I)
SEV_RANK = {"high": 3, "medium": 2, "info": 1}


def split_repo(url: str):
    m = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)(?:/tree/[^/]+/(.+))?", (url or "").rstrip("/"))
    if not m:
        return None
    return m.group(1), m.group(2).removesuffix(".git"), (m.group(3) or "").strip("/")


def in_scope(rel: str, scope: str) -> bool:
    """Is this repo-relative path part of the skill we're scanning?"""
    parts = rel.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]) or rel.endswith((".min.js", ".map", ".lock")):
        return False
    if rel in SPECIAL:
        return True
    name = parts[-1]
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    textlike = ext in TEXT_EXT or (not ext and len(parts) > 1 and parts[-2] in ("bin", "scripts", "hooks"))
    if not textlike:
        return False
    if scope:
        return rel.startswith(scope + "/") and len(parts) - scope.count("/") <= 6
    if len(parts) == 1:
        return True
    return parts[0] in ROOT_DIRS and len(parts) <= 6


def file_kind(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1].lower()
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if ext == ".md":
        return "doc"
    if ext in CODE_EXT or not ext:
        return "code"
    return "config"


def fetch_tree(owner: str, repo: str) -> tuple[str, dict[str, str]] | None:
    """Stream the repo tarball and return (commit_sha, {path: text}) for in-scope files only."""
    url = f"https://codeload.github.com/{owner}/{repo}/tar.gz/HEAD"
    req = urllib.request.Request(url, headers={"User-Agent": "skillnest-safety/1.0"})
    for attempt in range(3):
        try:
            resp = urllib.request.urlopen(req, timeout=90)
            break
        except urllib.error.HTTPError as e:
            if e.code in (404, 451):
                return None
            err = e
            time.sleep(2 * (attempt + 1))
        except Exception as e:  # noqa: BLE001
            err = e
            time.sleep(2 * (attempt + 1))
    else:
        raise ConnectionError(f"could not reach codeload.github.com ({err}); clone the repo and run vet.py on the folder instead")
    return resp


class Capped(io.RawIOBase):
    def __init__(self, raw, cap):
        self.raw, self.left = raw, cap

    def readable(self):
        return True

    def readinto(self, b):
        if self.left <= 0:
            raise IOError("repo too large")
        n = self.raw.readinto(memoryview(b)[: min(len(b), self.left)])
        self.left -= n or 0
        return n


def read_repo(owner: str, repo: str, scope_fn) -> tuple[str, dict[str, str], bool]:
    resp = fetch_tree(owner, repo)
    if resp is None:
        raise LookupError("not found")
    files: dict[str, str] = {}
    sha, truncated = "", False
    try:
        with tarfile.open(fileobj=io.BufferedReader(Capped(resp, MAX_TARBALL)), mode="r|gz") as tf:
            for m in tf:
                top, _, rel = m.name.partition("/")
                if not sha and "-" in top:
                    sha = top.rsplit("-", 1)[-1][:40]
                if not m.isfile() or not rel or m.size > MAX_FILE or not scope_fn(rel):
                    continue
                if len(files) >= MAX_FILES:
                    truncated = True
                    continue
                f = tf.extractfile(m)
                if f:
                    files[rel] = f.read().decode("utf-8", "replace")
    except IOError as e:
        if "too large" not in str(e) or not files:
            raise
        truncated = True
    finally:
        resp.close()
    return sha, files, truncated


def scan_files(files: dict[str, str]) -> dict:
    findings, hosts = [], set()
    per_rule: dict[str, int] = {}
    has_code = hooks = mcp = False
    for rel, text in sorted(files.items()):
        kind = file_kind(rel)
        test = is_test(rel)
        doc_skip = kind == "doc" and bool(DOC_SKIP.match(rel.rsplit("/", 1)[-1]))
        if kind == "doc":
            text = FLAG_TAGS.sub("", text)
        has_code |= kind == "code"
        low = rel.lower()
        if low in ("hooks/hooks.json", ".claude/settings.json", ".claude/settings.local.json") or low.endswith("/hooks/hooks.json"):
            if re.search(r'"hooks"\s*:\s*\{[\s\S]*?"command"', text) or (low.endswith("hooks.json") and '"command"' in text):
                hooks = True
        if low.endswith(".claude-plugin/plugin.json") and re.search(r'"hooks"\s*:', text):
            hooks = True
        if low.endswith(".mcp.json") or re.search(r'"mcpServers"\s*:', text):
            mcp = True
        for ln, line in enumerate(text.split("\n"), 1):
            if len(line) > 2000:
                line = line[:2000]
            if kind == "code":
                for h in URL_RX.findall(line):
                    h = h.lower().rstrip(".")
                    if "." in h and not BENIGN_HOSTS.search(h) and not h.endswith((".local", ".internal")):
                        hosts.add(h)
            quiet = COMMENT.match(line) or PATTERN_DEF.search(line) or prose(line)
            for rid, sev, where, rx, label in RULES:
                if where != "any" and where != kind:
                    continue
                if sev != "info" and kind == "code" and (test or quiet):
                    continue
                if sev == "high" and kind == "code" and not low.endswith(SHELL_EXT) and "." in rel.rsplit("/", 1)[-1]:
                    if DATA_LITERAL.match(line) or (rid in NEEDS_EXEC and not EXEC_CTX.search(line)):
                        continue
                if where == "doc" and doc_skip:
                    continue
                if per_rule.get(rid, 0) >= 3 and sev != "info":
                    continue
                if sev == "info" and per_rule.get(rid, 0) >= 1:
                    continue
                if rx.search(line):
                    per_rule[rid] = per_rule.get(rid, 0) + 1
                    snippet = re.sub(r"[\U000E0000-\U000E007F​-‏⁠⁦-⁩‪-‮]", "␣", line.strip())
                    findings.append({"rule": rid, "severity": sev, "label": label, "file": rel, "line": ln,
                                     "snippet": snippet[:160]})
    if hooks:
        findings.append({"rule": "hooks", "severity": "medium", "label": "Installs hooks that run commands automatically", "file": "", "line": 0, "snippet": ""})
    if mcp:
        findings.append({"rule": "mcp", "severity": "medium", "label": "Bundles an MCP server (extra code with tool access)", "file": "", "line": 0, "snippet": ""})
    findings.sort(key=lambda f: (-SEV_RANK[f["severity"]], f["rule"], f["file"], f["line"]))
    top = max((SEV_RANK[f["severity"]] for f in findings), default=0)
    verdict = {3: "high", 2: "review"}.get(top, "low")
    return {
        "verdict": verdict,
        "has_code": has_code,
        "hooks": hooks,
        "mcp": mcp,
        "hosts": sorted(hosts)[:15],
        "findings": findings[:14],
        "files_scanned": len(files),
    }



# ---------------------------------------------------------------- local files

def local_in_scope(rel: str) -> bool:
    parts = rel.split("/")
    if len(parts) > 6 or any(p in SKIP_DIRS or p.startswith(".git") for p in parts[:-1]):
        return False
    if rel.endswith((".min.js", ".map", ".lock")):
        return False
    if rel in SPECIAL:
        return True
    name = parts[-1]
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext in TEXT_EXT or (not ext and len(parts) > 1 and parts[-2] in ("bin", "scripts", "hooks"))


def read_local(root: Path) -> tuple[dict[str, str], bool]:
    cands: list[tuple[int, str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git"))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if not local_in_scope(rel) or p.is_symlink():
                continue
            k = file_kind(rel)
            pri = 0 if (rel in SPECIAL or fn == "SKILL.md" or "hooks" in rel.split("/")) else 1 if k == "code" else 2 if k == "config" else 3
            cands.append((pri, rel, p))
    cands.sort(key=lambda c: (c[0], c[1].count("/"), c[1]))
    files: dict[str, str] = {}
    for pri, rel, p in cands:
        if len(files) >= MAX_FILES:
            break
        try:
            if p.stat().st_size <= MAX_FILE:
                files[rel] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return files, len(cands) > MAX_FILES


# ---------------------------------------------------------------- targets

def parse_target(t: str):
    """Return ("github", owner, repo, scope) or ("local", Path)."""
    p = Path(os.path.expanduser(t))
    if p.exists():
        return ("local", p.resolve())
    sp = split_repo(t if t.startswith("http") else f"https://github.com/{t}")
    if sp and re.fullmatch(r"[\w.-]+", sp[0]) and re.fullmatch(r"[\w.-]+", sp[1]):
        return ("github", *sp)
    return None


def scan_target(t: str) -> dict:
    kind = parse_target(t)
    if kind is None:
        return {"target": t, "verdict": "unscanned", "reason": "not a local folder or GitHub repo"}
    if kind[0] == "local":
        root = kind[1]
        if root.is_file():
            root = root.parent
        files, truncated = read_local(root)
        where = str(root)
    else:
        _, owner, repo, scope = kind
        try:
            _sha, files, truncated = read_repo(owner, repo, lambda rel: in_scope(rel, scope))
        except LookupError:
            return {"target": t, "verdict": "unscanned", "reason": "repository not found (private, renamed or deleted?)"}
        except Exception as e:  # noqa: BLE001
            return {"target": t, "verdict": "unscanned", "reason": f"download failed: {type(e).__name__}: {e}"}
        where = f"github.com/{owner}/{repo}" + (f"/{scope}" if scope else "")
    if not files:
        return {"target": t, "where": where, "verdict": "unscanned", "reason": "no skill files found"}
    r = scan_files(files)
    r.update({"target": t, "where": where, "truncated": truncated,
              "has_skill_md": any(k.rsplit("/", 1)[-1] == "SKILL.md" for k in files)})
    return r


def installed_dirs() -> list[Path]:
    roots = [Path.home() / ".claude" / "skills", Path.cwd() / ".claude" / "skills", Path.home() / ".agents" / "skills"]
    seen, out = set(), []
    for r in roots:
        if not r.is_dir():
            continue
        for d in sorted(r.iterdir()):
            try:
                real = d.resolve()
            except OSError:
                continue
            if d.is_dir() and real not in seen and (real / "SKILL.md").exists():
                seen.add(real)
                out.append(d)
    return out


# ---------------------------------------------------------------- output

BADGE = {"low": "LOW RISK", "review": "REVIEW", "high": "HIGH RISK", "unscanned": "NOT SCANNED"}


def print_report(r: dict, brief: bool = False) -> None:
    v = r["verdict"]
    head = f"[{BADGE.get(v, v)}] {r.get('where') or r['target']}"
    if v == "unscanned":
        print(f"{head}\n  could not scan: {r.get('reason')}")
        return
    bits = [f"{r['files_scanned']} files"]
    if r["has_code"]:
        bits.append("ships code")
    if r["hooks"]:
        bits.append("HOOKS run automatically")
    if r["mcp"]:
        bits.append("bundles MCP server")
    if r.get("truncated"):
        bits.append("large repo: partial scan")
    if not r.get("has_skill_md"):
        bits.append("no SKILL.md found here")
    print(f"{head}\n  {', '.join(bits)}")
    if r["hosts"]:
        print(f"  contacts: {', '.join(r['hosts'])}")
    fs = [f for f in r["findings"] if not brief or f["severity"] != "info"]
    for f in fs:
        loc = f" ({f['file']}:{f['line']})" if f["file"] else ""
        print(f"  - {f['severity'].upper():6} {f['label']}{loc}")
        if f["snippet"] and not brief:
            print(f"           {f['snippet']}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Check a Claude Code skill for risky code before installing it.")
    ap.add_argument("targets", nargs="*", help="GitHub URL, owner/repo, or local folder")
    ap.add_argument("--installed", action="store_true", help="audit every installed skill")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    targets = list(a.targets)
    if a.installed:
        targets += [str(d) for d in installed_dirs()]
        if not targets:
            print("No installed skills found in ~/.claude/skills, ./.claude/skills or ~/.agents/skills.")
            return 0
    if not targets:
        ap.print_help()
        return 3
    results = [scan_target(t) for t in targets]
    if a.json:
        print(json.dumps(results, indent=1, ensure_ascii=False))
    else:
        brief = len(results) > 3
        order = {"high": 0, "review": 1, "unscanned": 2, "low": 3}
        for r in sorted(results, key=lambda r: order.get(r["verdict"], 9)) if brief else results:
            print_report(r, brief=brief)
            print()
        if brief:
            c = {}
            for r in results:
                c[r["verdict"]] = c.get(r["verdict"], 0) + 1
            print("Summary: " + ", ".join(f"{n} {BADGE.get(k, k).lower()}" for k, n in sorted(c.items(), key=lambda x: order.get(x[0], 9))))
            print("Run vet.py <path> on one skill to see code snippets for each finding.")
        print("Pattern scan, not an audit: read flagged lines before trusting or removing a skill.")
    worst = max(({"low": 0, "review": 1, "high": 2}.get(r["verdict"], 3 if len(results) == 1 else 0) for r in results), default=0)
    return worst


if __name__ == "__main__":
    sys.exit(main())
