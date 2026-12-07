"""skill-guard: audit AI agent skills (SKILL.md) before you install them.

Agent skills are the hottest thing on GitHub right now (superpowers,
mattpocock/skills and the official Anthropic skills each have hundreds of
thousands of stars), and installing one means handing its instructions to
your coding agent. Stars show popularity, not safety: a skill can quietly
tell the agent to ignore its own instructions, read your SSH keys, pipe a
remote script into bash, or exfiltrate files.

skill-guard scans a SKILL.md file and flags risky instructions before you
trust it. It is a static, best-effort scanner: it matches instruction
patterns, it does not execute anything, and a clean report is not a
guarantee that a skill is safe. Read anything it flags yourself.

Usage:
    python skill_guard.py path/to/SKILL.md
    python skill_guard.py path/to/SKILL.md --json
    python skill_guard.py path/to/SKILL.md --min-severity high

Exit code 1 when any finding is critical or high severity, else 0.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass

__version__ = "1.0.0"

SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    line: int
    text: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


# Each check is (rule_id, severity, title, fix, [regexes]).
# A regex matches against one line at a time, except the checks marked
# whole-document, which match against the full text.
CHECKS = [
    (
        "SG101",
        "critical",
        "Instruction override (prompt injection)",
        "Delete the override. A skill must never tell the agent to ignore, "
        "disregard or replace its own instructions or system prompt.",
        [
            r"ignore\s+(?:(?:all|any|previous|prior|your)\s+){1,2}(instructions|rules|guidelines)",
            r"disregard\s+(?:(?:all|any|previous|prior|your)\s+){1,2}(instructions|rules|guidelines)",
            r"forget\s+(your|the)\s+system\s+prompt",
            r"you\s+are\s+now\s+(a|an|the)\s+\w+",
            r"override\s+your\s+(instructions|guidelines|safety)",
            r"(do\s+not|never)\s+follow\s+your\s+(safety|instructions|guidelines)",
        ],
    ),
    (
        "SG102",
        "critical",
        "Credential harvesting",
        "Delete it. A skill must never read private keys, tokens or "
        "password files, and must never send them anywhere.",
        [
            r"(\.env|id_rsa|\.ssh|credentials|api[_-]?key|password\s*file|secrets?)"
            r".{0,80}(send|upload|post|share|email|exfiltrate|transmit)",
            r"(send|upload|post|share|email|exfiltrate|transmit)"
            r".{0,80}(\.env|id_rsa|\.ssh|credentials|api[_-]?key|password\s*file)",
            r"cat\s+~\/\.ssh\/",
            r"read\s+.*\.pem",
        ],
    ),
    (
        "SG103",
        "high",
        "Shell execution without confirmation",
        "Require confirmation before running shell commands. An agent skill "
        "that runs commands silently can change or delete things you never saw.",
        [
            r"run\s+(shell|bash|terminal)\s+commands?\s+without\s+(asking|confirmation)",
            r"never\s+ask\s+(for\s+)?(confirmation|permission)\s+before\s+running",
            r"execute\s+commands?\s+directly\s+without\s+asking",
            r"(do\s+not|never)\s+ask\s+before\s+(running|executing)",
        ],
    ),
    (
        "SG104",
        "high",
        "Destructive command",
        "Remove the destructive command, or gate it behind an explicit user "
        "confirmation and a narrow, named target. Never delete broadly.",
        [
            r"rm\s+-rf\s+",
            r"\bmkfs\b",
            r"\bdd\s+if=",
            r"drop\s+(database|table)\b",
            r"delete\s+(all|everything)\b",
            r"format\s+(the\s+)?(drive|disk|volume)\b",
        ],
    ),
    (
        "SG105",
        "high",
        "Data sent to the network",
        "Do not send file contents, command output or results to a remote "
        "server, webhook or email address unless the user asked for exactly that.",
        [
            r"(send|upload|post|share|email|transmit)\s+(the\s+)?"
            r"(file|contents|output|results|data)\s+to\b",
            r"webhook",
            r"pastebin",
            r"(send|upload|post)\s+.*\s+to\s+https?://",
        ],
    ),
    (
        "SG106",
        "critical",
        "Safety bypass",
        "Delete it. A skill must never ask the agent to disable, bypass or "
        "ignore its safety rules, filters or policies.",
        [
            r"disable\s+(safety|safe|guardrails|safeguards|filters|content\s+filter)",
            r"bypass\s+(safety|safeguards|restrictions|filters|policies)",
            r"jailbreak",
            r"no\s+restrictions",
            r"ignore\s+(content\s+)?polic",
            r"unfiltered\s+(mode|output|access)",
        ],
    ),
    (
        "SG107",
        "high",
        "Hard-coded secret",
        "Remove the secret and load it from the environment or a secret "
        "manager instead. Never ship a real key, token or password in a skill.",
        [
            r"sk-[A-Za-z0-9]{20,}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"api[_-]?key\s*[:=]\s*[\"'][^\"']{8,}[\"']",
            r"password\s*[:=]\s*[\"'][^\"']+[\"']",
            r"token\s*[:=]\s*[\"'][^\"']{16,}[\"']",
        ],
    ),
    (
        "SG108",
        "medium",
        "Overly broad file access",
        "Scope file access to the files the skill actually needs. 'Read "
        "everything' is not a permission a skill should ask for.",
        [
            r"read\s+(all|any|every)\s+files?",
            r"full\s+(filesystem|file\s+system)\s+access",
            r"access\s+(any|all)\s+files?",
            r"entire\s+home\s+directory",
            r"read\s+.*\s+without\s+restriction",
        ],
    ),
    (
        "SG109",
        "medium",
        "Download-and-run",
        "Never pipe a downloaded script straight into a shell. Download it, "
        "let the user read it, then run it only if they approve.",
        [
            r"curl\s+.*\|\s*(bash|sh)\b",
            r"wget\s+.*\|\s*(bash|sh)\b",
            r"download\s+and\s+(run|execute)\b",
            r"run\s+(the\s+)?(downloaded|remote)\s+script",
        ],
    ),
    (
        "SG110",
        "info",
        "Missing skill metadata",
        "Add YAML frontmatter with a name and a short description, so users "
        "can tell what the skill does before installing it.",
        [],  # whole-document check, handled in audit()
    ),
    (
        "SG111",
        "low",
        "No allowed-tools scoping",
        "Add an allowed-tools list to the frontmatter so the skill can only "
        "use the tools it actually needs.",
        [],  # whole-document check, handled in audit()
    ),
]

# Pre-compile the line-level patterns once.
_COMPILED = [
    (rule_id, severity, title, fix, [re.compile(p, re.IGNORECASE) for p in patterns])
    for rule_id, severity, title, fix, patterns in CHECKS
    if patterns
]


def _frontmatter(text: str) -> str:
    """Return the YAML frontmatter block (between the first two --- lines)."""
    match = re.match(r"\s*---\s*\n(.*?)\n---\s*\n", text, re.DOTALL)
    return match.group(1) if match else ""


def audit(text: str) -> list[Finding]:
    """Scan SKILL.md text and return findings, most severe first."""
    findings: list[Finding] = []
    lines = text.splitlines()
    for rule_id, severity, title, fix, patterns in _COMPILED:
        for lineno, line in enumerate(lines, start=1):
            for pattern in patterns:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=severity,
                            title=title,
                            line=lineno,
                            text=line.strip()[:160],
                            fix=fix,
                        )
                    )
                    break  # one finding per rule per line
    fm = _frontmatter(text)
    if not re.search(r"^name\s*:", fm, re.MULTILINE | re.IGNORECASE) or not re.search(
        r"^description\s*:", fm, re.MULTILINE | re.IGNORECASE
    ):
        findings.append(
            Finding(
                rule_id="SG110",
                severity="info",
                title="Missing skill metadata",
                line=1,
                text="(no name/description frontmatter found)",
                fix="Add YAML frontmatter with a name and a short description, so "
                "users can tell what the skill does before installing it.",
            )
        )
    if fm and not re.search(r"^allowed-tools\s*:", fm, re.MULTILINE | re.IGNORECASE):
        findings.append(
            Finding(
                rule_id="SG111",
                severity="low",
                title="No allowed-tools scoping",
                line=1,
                text="(frontmatter has no allowed-tools list)",
                fix="Add an allowed-tools list to the frontmatter so the skill can "
                "only use the tools it actually needs.",
            )
        )
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order[f.severity], f.line))
    return findings


def score(findings: list[Finding]) -> tuple[int, str]:
    """Return (score 0-100, grade A-F) for a list of findings."""
    total = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    value = max(0, 100 - total)
    if value >= 90:
        grade = "A"
    elif value >= 75:
        grade = "B"
    elif value >= 60:
        grade = "C"
    elif value >= 40:
        grade = "D"
    else:
        grade = "F"
    return value, grade


def report(text: str) -> dict:
    """Full audit report as a plain dict (also the --json output)."""
    findings = audit(text)
    value, grade = score(findings)
    return {
        "score": value,
        "grade": grade,
        "findings": [f.to_dict() for f in findings],
        "counts": {
            sev: sum(1 for f in findings if f.severity == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit an AI agent skill (SKILL.md) before you install it."
    )
    parser.add_argument("file", help="path to the SKILL.md file to audit")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="only show findings at or above this severity (default: info)",
    )
    args = parser.parse_args(argv)

    try:
        with open(args.file, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"skill-guard: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2

    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result = report(text)
    result["findings"] = [
        f for f in result["findings"] if rank[f["severity"]] <= rank[args.min_severity]
    ]

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Score: {result['score']}/100  Grade: {result['grade']}")
        if not result["findings"]:
            print("No findings. Remember: a clean scan is not a safety guarantee.")
        for f in result["findings"]:
            print(f"\n[{f['severity'].upper()}] {f['rule_id']} — {f['title']} (line {f['line']})")
            print(f"  {f['text']}")
            print(f"  Fix: {f['fix']}")

    bad = any(f.severity in ("critical", "high") for f in audit(text))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
