#!/usr/bin/env python3
"""skill-scout find: search ~4,600 Claude Code skills by what you need, with a
safety verdict for each result.

  find.py "review pull requests"
  find.py "make slides" --risk low          # only skills scanned as low risk
  find.py "postgres" --category integrations --limit 8
  find.py --show <slug>                     # full details for one result
  find.py "pdf" --json

The index (one ~600 KB gzipped download from skillnest.dev) is cached for 24h in
~/.cache/skill-scout/ and searched locally. Nothing about your query is sent
anywhere. Standard library only.
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

INDEX_URL = os.environ.get("SKILL_SCOUT_INDEX", "https://skillnest.dev/api/v1/search.json")
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "skill-scout" / "search.json"
MAX_AGE = 24 * 3600

STOP = set("""a an and are as at be best by can claude code do does for from get good help i in into is it
me my need of on or please recommend show skill skills some something that the this to tool tools
use using want way what which with you your agent agents find looking""".split())
# verbs that describe the ask but rarely appear in skill text: scored, never required
SOFT = set("make makes making create creating generate generating build building turn convert do write writing".split())

# small, hand-picked expansions for how people phrase needs vs how authors tag skills
SYN = {
    "pr": ["pull", "request", "review"], "pull": ["pr"], "unit": ["test", "testing"], "prs": ["pull", "request", "review"],
    "slides": ["presentation", "deck", "pptx", "slide"], "slide": ["presentation", "deck", "pptx"],
    "presentation": ["slides", "deck", "pptx"], "deck": ["slides", "presentation"],
    "test": ["testing", "tests", "tdd"], "tests": ["testing", "test", "tdd"], "testing": ["test", "tests", "tdd"],
    "db": ["database", "sql"], "database": ["sql", "db"], "postgres": ["postgresql", "sql"],
    "ui": ["frontend", "design", "interface"], "ux": ["design", "frontend"],
    "frontend": ["ui", "react", "css"], "docs": ["documentation", "docx"], "word": ["docx"],
    "excel": ["xlsx", "spreadsheet"], "spreadsheet": ["xlsx", "excel", "csv"], "sheets": ["spreadsheet", "xlsx"],
    "security": ["vulnerability", "audit", "secure"], "audit": ["security", "review"],
    "video": ["remotion", "ffmpeg"], "image": ["images", "picture"], "chart": ["charts", "visualization"],
    "seo": ["search", "ranking"], "k8s": ["kubernetes"], "kubernetes": ["k8s"],
    "commit": ["git", "commits"], "git": ["github", "commit"], "debug": ["debugging", "bug"],
    "refactor": ["refactoring", "cleanup"], "api": ["rest", "endpoint"], "mobile": ["ios", "android"],
    "writing": ["write", "prose", "copywriting"], "blog": ["writing", "content", "article"],
}
BADGE = {"low": "low risk", "review": "review", "high": "HIGH RISK", "not_scanned": "not scanned"}
RANK = {"low": 0, "review": 1, "not_scanned": 1, "high": 2}


def load_index(refresh: bool = False) -> dict:
    fresh = CACHE.exists() and time.time() - CACHE.stat().st_mtime < MAX_AGE
    if fresh and not refresh:
        return json.loads(CACHE.read_text(encoding="utf-8"))
    try:
        req = urllib.request.Request(INDEX_URL, headers={"User-Agent": "skill-scout/1.0", "Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            if r.headers.get("Content-Encoding") == "gzip" or raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
        data = json.loads(raw)
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return data
    except Exception as e:  # noqa: BLE001
        if CACHE.exists():
            print(f"(offline: using cached index, {e.__class__.__name__})", file=sys.stderr)
            return json.loads(CACHE.read_text(encoding="utf-8"))
        sys.exit(f"Could not download the skill index from {INDEX_URL}: {e}")


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9][a-z0-9+#.]*[a-z0-9+#]|[a-z0-9]", text.lower().replace("-", " ").replace("_", " "))


def stem(w: str) -> str:
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 5 and w.endswith("ing"):
        return w[:-3]
    if len(w) > 3 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def query_terms(q: str) -> list[list[str]]:
    """One group per meaningful query word: [word, synonyms...] (all stemmed)."""
    groups = []
    for w in words(q):
        if w in STOP or len(w) < 2 and not w.isdigit():
            continue
        g = [stem(w)] + [stem(x) for x in SYN.get(w, [])]
        groups.append((w in SOFT, list(dict.fromkeys(g))))
    if all(soft for soft, _ in groups):
        groups = [(False, g) for _, g in groups]
    return groups


def fields(s: dict) -> dict[str, set[str]]:
    return {
        "name": {stem(w) for w in words(s["n"] + " " + s["s"])},
        "tags": {stem(w) for t in s["t"] for w in words(t)},
        "desc": {stem(w) for w in words(s["d"])},
        "cat": {stem(w) for w in words(s["c"])},
    }


WEIGHT = {"name": 3.0, "tags": 2.5, "desc": 1.5, "cat": 1.0}


def search(data: dict, q: str, risk: str, category: str, limit: int) -> list[tuple[float, dict]]:
    groups = query_terms(q)
    if not groups:
        return []
    skills = data["skills"]
    idx = [(s, fields(s)) for s in skills]
    n = len(idx)
    df: dict[str, int] = {}
    for _, f in idx:
        for t in set().union(*f.values()):
            df[t] = df.get(t, 0) + 1
    max_rank = {"low": 0, "review": 1, "any": 2}[risk]
    hard = [g for soft, g in groups if not soft]
    need = len(hard) if len(hard) <= 2 else math.ceil(len(hard) * 0.6)
    out = []
    for s, f in idx:
        if RANK.get(s["v"], 1) > max_rank or (category and s["c"] != category):
            continue
        score, hit = 0.0, 0
        for soft, g in groups:
            best = 0.0
            for j, t in enumerate(g):
                idf = math.log(1 + n / (1 + df.get(t, 0)))
                syn = 1.0 if j == 0 else 0.6
                for fld, w in WEIGHT.items():
                    if t in f[fld]:
                        best = max(best, w * idf * syn)
            if best:
                hit += 0 if soft else 1
                score += best * (0.3 if soft else 1)
        if hit < need:
            continue
        score *= hit / max(1, len(hard))
        pop = 0.35 * math.log10(1 + s["st"]) + 0.45 * math.log10(1 + s.get("w", 0)) + (0.8 if s["o"] else 0)
        stale = s["lc"] and s["lc"] < time.strftime("%Y-%m-%d", time.gmtime(time.time() - 365 * 86400))
        score = score * (1 + 0.4 * pop) - (1.5 if stale else 0) - (2.0 if s["v"] == "high" else 0)
        out.append((score, s))
    out.sort(key=lambda x: -x[0])
    return out[:limit]


def one_line_install(s: dict) -> str:
    cmd = s["i"].strip()
    if "\n" in cmd:
        cmd = " && ".join(x.strip() for x in cmd.splitlines() if x.strip())
    return cmd


def fmt(s: dict, i: int | None = None, full: bool = False) -> str:
    v = s["v"]
    lead = f"{i}. " if i is not None else ""
    meta = [f"{BADGE.get(v, v)}"]
    if s["st"]:
        meta.append(f"{s['st']:,} stars")
    if s.get("w"):
        meta.append(f"{s['w']:,} installs/wk (repo)")
    if s["lc"]:
        meta.append(f"updated {s['lc']}")
    if s["o"]:
        meta.append("official")
    lines = [f"{lead}{s['n']}  [{s['s']}] by {s['a'] or '?'}  ({', '.join(meta)})", f"   {s['d']}"]
    if s["f"]:
        lines.append(f"   flags: {'; '.join(s['f'])}")
    if full and s["h"]:
        lines.append(f"   contacts: {', '.join(s['h'])}")
    if s["r"]:
        lines.append(f"   repo: {s['r']}")
    if s["i"]:
        lines.append(f"   install: {one_line_install(s)}")
    if full and s["p"]:
        lines.append(f"   plugin: {s['p']}")
    if full:
        lines.append(f"   scan details: https://skillnest.dev/skills/{s['s']}/#safety")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Search Claude Code skills by need, with safety verdicts.")
    ap.add_argument("query", nargs="*")
    ap.add_argument("--risk", choices=["low", "review", "any"], default="review",
                    help="low = only skills scanned low risk; review (default) = hide high risk; any = show all")
    ap.add_argument("--category", default="")
    ap.add_argument("--limit", type=int, default=6)
    ap.add_argument("--show", metavar="SLUG")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--refresh", action="store_true", help="re-download the index now")
    a = ap.parse_args()

    data = load_index(a.refresh)
    if a.show:
        s = next((x for x in data["skills"] if x["s"] == a.show), None)
        if not s:
            print(f"No skill with slug '{a.show}'.")
            return 1
        print(json.dumps(s, indent=1, ensure_ascii=False) if a.json else fmt(s, full=True))
        return 0
    q = " ".join(a.query).strip()
    if not q:
        ap.print_help()
        return 1
    res = search(data, q, a.risk, a.category, a.limit)
    if a.json:
        print(json.dumps([dict(s, score=round(sc, 2)) for sc, s in res], indent=1, ensure_ascii=False))
        return 0
    if not res:
        print(f"No match for '{q}' at risk level '{a.risk}'. Try fewer or different words, or --risk any.")
        return 1
    for i, (_, s) in enumerate(res, 1):
        print(fmt(s, i))
        print()
    print(f"Index: {data.get('count')} skills, built {str(data.get('generated_at', ''))[:10]} by skillnest.dev. "
          "Verdicts come from an automated pattern scan, not an audit: run vet.py on a repo before installing.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
