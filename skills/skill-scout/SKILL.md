---
name: skill-scout
description: Find a Claude Code skill for a task and check it for risky code before installing it, or audit the skills already installed. Use when the user asks "is there a skill for X", wants a skill recommendation, pastes a skill's GitHub link and asks if it is safe or worth installing, is about to install a skill from GitHub, or asks to check, audit or clean up their installed skills.
---

# skill-scout

Two jobs: **find** the right skill for what the user is doing, and **vet** a skill's
files for risky patterns before it gets installed. Both scripts are Python standard
library only and live next to this file in `scripts/`.

- `scripts/find.py` searches an index of ~4,600 public skills (downloaded once from
  skillnest.dev, cached 24h, searched locally) and shows a safety verdict for each.
- `scripts/vet.py` downloads a skill's repo into memory (never runs it) and scans
  SKILL.md, scripts, hooks, MCP and plugin config. It also audits installed skills.

Run them with `python3 <this skill's folder>/scripts/<name>.py`.

## Finding a skill

1. Turn the need into 2-3 short keyword queries, written the way a skill author would
   describe the skill, not the way the user asked. Example: "can Claude check my PRs
   before I merge" becomes `code review`, `pr review`, `review pull requests`.
2. Run each one: `find.py "<query>" --limit 10`. Add `--risk low` if the user only
   wants skills that scanned clean, `--category <name>` if it helps narrow.
3. Merge the results and pick the 3-5 that best fit. Judge fit from the description,
   not the name. Then prefer, in order: low risk over review; maintained (updated in
   the last ~6 months) over stale; official or widely used (stars, weekly installs)
   over unknown. Drop results that are not really skills for this job (personal
   dotfiles, desktop apps, huge "everything" collections) unless nothing else fits.
4. Present each pick in a few lines: name and author, one sentence on why it fits
   *this* user's task, the risk verdict with any flags in plain words, popularity and
   last update, and the install command. Say "not scanned" plainly when it applies.
   If two picks overlap, say which you would choose and why.
5. If nothing fits well, say so. Do not stretch a weak match into a recommendation.

Do not install anything during this step.

## Vetting a skill before install

Do this whenever the user picks a skill to install, pastes a skill repo link, or asks
whether a skill is safe.

1. Run `vet.py <github-url-or-owner/repo>`. A `/tree/<branch>/<path>` URL scans just
   that skill inside a larger repo. For a folder already on disk, pass the path.
   If the download fails (offline, proxy), `git clone --depth 1` the repo to a temp
   folder and run `vet.py` on that folder.
2. Explain each finding in plain words and say whether it is **expected for what the
   skill claims to do**. A deploy skill running shell commands is normal. A markdown
   formatter reading `~/.ssh`, posting to a webhook, or installing hooks is not.
   Open the flagged file at the reported line and read the surrounding code before
   you judge it; the scan works line by line and has no context.
3. Give a clear recommendation:
   - **HIGH RISK**: advise against installing unless the flagged code is plainly a
     false positive you have read and can explain.
   - **REVIEW**: install only if every medium finding is explained by the skill's
     purpose; name anything that is not.
   - **LOW RISK**: no risky patterns found. Say exactly that. Never call a skill
     "safe" or "verified": this is a pattern scan, not an audit.
   Also mention hooks (they run on every matching event without being asked) and
   bundled MCP servers (extra code with tool access) even when the verdict is low.
4. Install only after the user confirms, using the command `find.py` printed (or
   `find.py --show <slug>` for details). Show the command before running it.

## Auditing installed skills

1. Run `vet.py --installed`. It checks `~/.claude/skills`, `./.claude/skills` and
   `~/.agents/skills`, and lists high risk first.
2. For anything HIGH or REVIEW, run `vet.py <that folder>` to see the code lines, read
   them, and explain what each one does.
3. Suggest removing a skill only with a reason the user can check. Never delete,
   move or edit skill folders without asking first.

## Notes

- Exit codes for `vet.py`: 0 low, 1 review, 2 high, 3 could not scan.
- `find.py --refresh` re-downloads the index. `--json` on either script gives
  machine-readable output.
- The index comes from https://skillnest.dev (public data about public GitHub repos).
  Your queries are searched locally and never sent anywhere.
