# skill-scout

A Claude Code skill that finds the right skill for what you're doing, and checks it
for risky code before it lands in `~/.claude/skills`.

Ask Claude things like:

- "Is there a skill for reviewing pull requests?"
- "Is https://github.com/someone/cool-skill safe to install?"
- "Audit the skills I have installed."

## What it does

**Find.** Searches ~4,600 public skills by what you need (not just by name), using
2-3 phrasings, then picks the 3-5 that actually fit. Each result shows a safety
verdict, flags in plain words, stars, weekly installs, last update and the install
command. The index is one ~600 KB download, cached for 24h and searched locally, so
your queries never leave your machine.

**Vet.** Before you install, it downloads the repo tarball into memory (nothing is
written or executed) and scans SKILL.md, scripts, hooks, MCP and plugin config for:

| Severity | Examples |
|---|---|
| High | obfuscated `eval`/`exec`, reverse shells, reading `~/.ssh`, cloud credentials, browser cookies or crypto wallets, posting to request-capture services, `rm -rf ~`, hidden Unicode tag characters in instructions |
| Medium | `curl ... \| bash`, hooks that run automatically, bundled MCP servers, telemetry, chat webhooks, Keychain reads |
| Info | ships code, hosts it contacts, shell commands, env vars read |

Claude then reads the flagged lines and tells you whether each one is expected for
what the skill claims to do. A deploy skill running shell commands is normal; a
markdown formatter reading your SSH key is not.

**Audit.** `--installed` checks every skill in `~/.claude/skills`, `./.claude/skills`
and `~/.agents/skills`, worst first.

## Install

```bash
npx skills add skillnest-dev/skill-scout
```

or as a Claude Code plugin:

```
/plugin marketplace add skillnest-dev/skill-scout
/plugin install skill-scout@skill-scout
```

or by hand:

```bash
git clone --depth 1 https://github.com/skillnest-dev/skill-scout.git /tmp/skill-scout
cp -r /tmp/skill-scout/skills/skill-scout ~/.claude/skills/skill-scout
```

Needs Python 3.9+. No dependencies.

## Use the scripts directly

```bash
python3 skills/skill-scout/scripts/find.py "code review" --limit 10
python3 skills/skill-scout/scripts/find.py "slides" --risk low
python3 skills/skill-scout/scripts/vet.py owner/repo
python3 skills/skill-scout/scripts/vet.py https://github.com/owner/repo/tree/main/skills/one-skill
python3 skills/skill-scout/scripts/vet.py --installed
```

`vet.py` exits 0 (low), 1 (review), 2 (high) or 3 (could not scan), so it also works
as a CI or pre-install check.

## Limits

This is a pattern scan, not an audit. It can miss a well-hidden payload and it can
flag legitimate code. Every finding includes `file:line` so you can read it yourself.
"Low risk" means no risky patterns were found, not that the skill is safe.

The index and verdicts come from [SkillNest](https://skillnest.dev), which scans the
public skills it lists with the same rules. MIT licensed.
