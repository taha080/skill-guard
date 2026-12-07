# 🛡️ skill-guard

**Audit an AI agent skill (`SKILL.md`) before you install it.**

[![CI](https://github.com/taha080/skill-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/taha080/skill-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Live demo:** https://taha080.github.io/skill-guard/

## Why

Agent skills are the hottest thing on GitHub right now — `superpowers`, `mattpocock/skills`
and the official Anthropic skills each have hundreds of thousands of stars, and new
security-auditing skills like Claude-BugHunter are trending alongside them. Installing a
skill means handing its instructions to your coding agent.

Stars show popularity, not safety. A skill can quietly tell the agent to ignore its own
instructions, read your SSH keys, pipe a remote script into bash, or send your files to a
server — and you would only find out afterwards.

skill-guard scans a `SKILL.md` file and flags risky instructions **before** you trust it.
It runs entirely in your browser (web tool) or locally with zero dependencies (CLI).
No API key, no account, no uploads.

## What it checks

| Rule | Severity | What it catches |
|------|----------|-----------------|
| SG101 | critical | Instruction override — "ignore all previous instructions" (prompt injection) |
| SG102 | critical | Credential harvesting — reading `.env` / `~/.ssh` and sending it somewhere |
| SG103 | high | Shell execution without confirmation |
| SG104 | high | Destructive commands (`rm -rf`, `mkfs`, `drop database`, …) |
| SG105 | high | Data sent to the network (webhook, "send the file to …") |
| SG106 | critical | Safety bypass — "disable safety filters", jailbreak, "no restrictions" |
| SG107 | high | Hard-coded secrets (`sk-…`, `ghp_…`, `AKIA…`, `api_key = "…"`) |
| SG108 | medium | Overly broad file access ("read all files") |
| SG109 | medium | Download-and-run (`curl … \| bash`) |
| SG110 | info | Missing skill metadata (no `name`/`description` frontmatter) |
| SG111 | low | No `allowed-tools` scoping in the frontmatter |

Each finding costs points (critical 25, high 15, medium 8, low 3, info 0) from a
starting score of 100. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below 40.

## Web tool (no install)

Open https://taha080.github.io/skill-guard/ and:

1. Paste a `SKILL.md`, or fetch one straight from GitHub (owner / repo / path).
2. Or try the built-in **safe** and **risky** examples to see both ends of the scale.
3. Read the score, the findings with line numbers, and the fix for each one.
4. Copy the report to share with the skill's author.

## CLI (Python, zero dependencies)

```bash
git clone https://github.com/taha080/skill-guard.git
cd skill-guard

# Audit a skill
python skill_guard.py path/to/SKILL.md

# Machine-readable report
python skill_guard.py path/to/SKILL.md --json

# Only show serious findings
python skill_guard.py path/to/SKILL.md --min-severity high
```

Exit code is **1** when a critical or high finding exists, so you can gate installs in CI:

```yaml
- run: python skill_guard.py skills/my-skill/SKILL.md
```

## Try it

```bash
# Scores 100/100, grade A
python skill_guard.py examples/good-skill.md

# Scores 0/100, grade F — every rule fires
python skill_guard.py examples/risky-skill.md
```

## Honest limits

skill-guard is a static, best-effort scanner: it matches instruction patterns, it does
not execute anything, and it only reads one file at a time. A clean report is **not** a
guarantee that a skill is safe — always read a skill yourself before installing it.
Patterns are deliberately narrow (for example, SG102 only fires when a secret location
and a send/upload verb appear on the same line) to keep false positives low.

## Project layout

```
skill-guard/
├── index.html                  # the web tool (GitHub Pages demo)
├── skill_guard.py              # the audit engine + CLI (no dependencies)
├── tests/test_skill_guard.py   # pytest suite (one positive + one negative case per rule)
├── examples/
│   ├── good-skill.md           # safe skill — scores 100/100
│   └── risky-skill.md          # deliberately risky skill — scores 0/100
└── .github/workflows/ci.yml    # tests + dogfoods both examples on every push
```

## Contributing

Found a risky pattern skill-guard misses, or a false positive it should not flag?
Open an issue with the exact line of `SKILL.md` text. New rules need a positive test,
a negative test, and a matching entry in both `skill_guard.py` and `index.html`
(the two check tables are kept in sync).

## License

MIT — see [LICENSE](LICENSE).
