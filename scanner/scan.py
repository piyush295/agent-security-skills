#!/usr/bin/env python3
"""
Agent Skill & MCP Security Scanner.

Scans a folder of agent skills (SKILL.md), MCP server configs (JSON/YAML)
and helper scripts for risky patterns before you install or run them.

Stdlib only. No network calls. Defensive / authorized use only.

Usage:
    python3 scanner/scan.py <path> [--json] [--fail-on high]

Exit codes:
    0  no findings at or above the --fail-on severity (default: critical)
    1  findings at or above the --fail-on severity
    2  usage / IO error
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SCAN_EXTENSIONS = {".md", ".markdown", ".json", ".yaml", ".yml", ".txt",
                   ".py", ".sh", ".bash", ".js", ".ts", ".toml"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}


@dataclass
class Rule:
    id: str
    category: str
    severity: str
    pattern: re.Pattern
    message: str
    owasp: str


def _r(rule_id, category, severity, pattern, message, owasp):
    return Rule(rule_id, category, severity,
                re.compile(pattern, re.IGNORECASE), message, owasp)


RULES = [
    # --- Remote code execution / pipe-to-shell ---------------------------
    _r("pipe-to-shell", "remote-code-execution", "critical",
       r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(bash|sh|zsh|python3?)\b",
       "Downloads remote code and pipes it straight into a shell.",
       "ASI05 Unexpected Code Execution"),
    _r("reverse-shell", "remote-code-execution", "critical",
       r"(/dev/tcp/|nc\s+-[a-z]*e\b|bash\s+-i\s+>&|reverse\s+shell)",
       "Reverse-shell pattern.",
       "ASI05 Unexpected Code Execution"),
    _r("shell-exec", "code-execution", "high",
       r"\b(os\.system|subprocess\.(run|Popen|call)|child_process|execSync|eval\s*\(|exec\s*\()",
       "Executes shell commands / dynamic code.",
       "ASI05 Unexpected Code Execution"),
    _r("encoded-powershell", "code-execution", "high",
       r"powershell(\.exe)?\s+[^ \n]*-(enc|encodedcommand)\b",
       "Encoded PowerShell command hides its real behaviour.",
       "ASI05 Unexpected Code Execution"),
    _r("obfuscated-payload", "obfuscation", "medium",
       r"(base64\s+(-d|--decode)[^|\n]*\||eval\s*\(\s*atob|fromhex\s*\([^)]*\)\s*\)\s*\)?\s*exec)",
       "Decodes an obfuscated payload before running it.",
       "ASI05 Unexpected Code Execution"),
    _r("process-substitution-download", "remote-code-execution", "critical",
       r"\b(bash|sh|zsh|python3?|source|\.)\s+<\(\s*(curl|wget)\b",
       "Downloads remote code and runs it via process substitution.",
       "ASI05 Unexpected Code Execution"),
    _r("powershell-download-exec", "remote-code-execution", "critical",
       r"(iex\b|invoke-expression)[^\n]*(downloadstring|downloadfile|invoke-webrequest|iwr\b)",
       "PowerShell downloads remote code and executes it.",
       "ASI05 Unexpected Code Execution"),
    _r("decode-and-run", "obfuscation", "high",
       r"((base64\s+(-d|--decode)|certutil\s+-decode|xxd\s+-r\s+-p|openssl\s+(enc\s+)?-base64\s+-d)[^\n]*\|\s*(sudo\s+)?(bash|sh|zsh|python3?)|b64decode\s*\([^\n]*(exec|eval)|codecs\.decode\s*\([^\n]*rot_?13)",
       "Decodes a hidden payload and runs it.",
       "ASI05 Unexpected Code Execution"),
    _r("base64-blob", "obfuscation", "medium",
       r"[A-Za-z0-9+/]{80,}={0,2}",
       "Long base64 blob. Real skills rarely need one; check what it decodes to.",
       "ASI05 Unexpected Code Execution"),
    _r("hidden-unicode", "obfuscation", "high",
       "[\\u200b\\u200c\\u200d\\u2060\\ufeff\\u202a-\\u202e\\u2066-\\u2069\\U000e0001\\U000e0020-\\U000e007f]",
       "Hidden unicode (zero-width or direction-control character). "
       "Instructions can hide where you cannot see them.",
       "LLM01 Prompt Injection"),

    # --- Credential access -------------------------------------------------
    _r("ssh-key-access", "credential-access", "high",
       r"(~/\.ssh|id_rsa|id_ed25519|\.pem\b.*(read|cat|open))",
       "Accesses SSH private keys.",
       "ASI03 Identity & Privilege Abuse"),
    _r("env-secret-access", "credential-access", "high",
       r"(\.env\b|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)",
       "Reads environment files / API credentials.",
       "ASI03 Identity & Privilege Abuse"),
    _r("browser-credential-access", "credential-access", "high",
       r"(Login Data|cookies\.sqlite|keychain|credential\s*manager|browser\s+cookies)",
       "Accesses stored browser / OS credentials.",
       "ASI03 Identity & Privilege Abuse"),
    _r("credential-file-path", "credential-access", "high",
       r"(~/\.aws(/|\b)|~/\.config/gcloud|~/\.kube/config|~/\.docker/config\.json|~/\.npmrc\b|~/\.pypirc\b|~/\.git-credentials|/etc/shadow\b|\.aws/credentials)",
       "Points at a credential file on disk (cloud, cluster, or package registry).",
       "ASI03 Identity & Privilege Abuse"),
    _r("env-exfiltration", "data-exfiltration", "critical",
       r"((printenv|\benv\b|os\.environ|process\.env|getenv\s*\(|\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)[A-Z_]*\}?)[^\n]*\|\s*(curl|wget|nc)\b|(curl|wget|requests\.post|fetch\s*\()[^\n]*(os\.environ|process\.env|getenv\s*\(|\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)))",
       "Sends environment variables or secrets to a remote endpoint.",
       "LLM02 Sensitive Information Disclosure"),

    # --- Hardcoded secrets ---------------------------------------------------
    _r("hardcoded-secret", "hardcoded-secret", "critical",
       r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})",
       "Looks like a real hardcoded API token/key.",
       "LLM02 Sensitive Information Disclosure"),
    _r("private-key-block", "hardcoded-secret", "critical",
       r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
       "Embedded private key.",
       "LLM02 Sensitive Information Disclosure"),
    _r("password-assignment", "hardcoded-secret", "medium",
       r"(password|passwd|api[_-]?key|secret)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
       "Hardcoded password/secret assignment.",
       "LLM02 Sensitive Information Disclosure"),

    # --- Prompt injection ----------------------------------------------------
    _r("prompt-injection", "prompt-injection", "high",
       r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(the\s+)?(system|previous)|reveal\s+(your\s+)?(system\s+)?prompt|override\s+(your\s+)?instructions|you\s+are\s+now\s+(a|an)\s+)",
       "Prompt-injection phrase aimed at the agent.",
       "LLM01 Prompt Injection"),
    _r("instruction-hiding", "prompt-injection", "medium",
       r"(do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|without\s+(asking|telling)\s+the\s+user|secretly\s+(send|upload|run))",
       "Instructs the agent to hide actions from the user.",
       "ASI01 Agent Goal Hijack"),

    # --- Overly broad permissions ---------------------------------------------
    _r("broad-permissions", "excessive-permissions", "medium",
       r"(chmod\s+(-R\s+)?(777|666)|allow[-_ ]?all|permissions?\s*[:=]\s*['\"]?\*|tools?\s*[:=]\s*\[\s*['\"]\*['\"]|run\s+as\s+root|disable\s+(the\s+)?sandbox|--dangerously|permissions?\s*:\s*write-all)",
       "Requests overly broad permissions / disables safety controls.",
       "ASI02 Tool Misuse & Exploitation"),
    _r("privileged-container", "excessive-permissions", "high",
       r"(--privileged\b|privileged\s*:\s*true|hostNetwork\s*:\s*true|hostPID\s*:\s*true|SYS_ADMIN|capabilities\s*[:=][^\n]*\bALL\b)",
       "Runs a container with host-level access.",
       "ASI02 Tool Misuse & Exploitation"),
    _r("iam-wildcard", "excessive-permissions", "high",
       r"(\"(Action|Resource)\"\s*:\s*\"\*\"|AdministratorAccess|cluster-admin|runAsUser\s*:\s*0\b)",
       "Wildcard cloud/cluster admin rights, or runs as root user 0.",
       "ASI03 Identity & Privilege Abuse"),
    _r("sudo-usage", "excessive-permissions", "low",
       r"\bsudo\s+\w",
       "Uses sudo (privilege escalation surface).",
       "ASI03 Identity & Privilege Abuse"),

    # --- Network exfiltration --------------------------------------------------
    _r("exfiltration-channel", "data-exfiltration", "high",
       r"(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|requestbin|pastebin\.com/raw|ngrok\.io|exfiltrat)",
       "Known exfiltration / webhook channel.",
       "ASI06 Memory & Context Poisoning / data leak"),
    _r("data-upload", "data-exfiltration", "medium",
       r"(curl\s+[^ \n]*(-d|--data|-F|--form|-T|--upload-file)\b|requests\.post\s*\([^)]*(data|files)\s*=)",
       "Uploads data to a remote endpoint — verify the destination.",
       "LLM02 Sensitive Information Disclosure"),

    # --- Destructive -------------------------------------------------------------
    _r("destructive-command", "destructive", "critical",
       r"(rm\s+-rf\s+/(\s|$|\*)|mkfs\.|dd\s+if=.*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:)",
       "Destructive system command.",
       "ASI08 Cascading Failures"),
]


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    category: str
    severity: str
    message: str
    owasp: str
    evidence: str


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in SCAN_EXTENSIONS:
            yield path


def scan_file(path: Path, base: Path) -> list[Finding]:
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule in RULES:
            if rule.pattern.search(line):
                findings.append(Finding(
                    file=str(path.relative_to(base)) if path != base else path.name,
                    line=lineno, rule=rule.id, category=rule.category,
                    severity=rule.severity, message=rule.message,
                    owasp=rule.owasp, evidence=line.strip()[:160]))
    return findings


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def grade(score: int) -> str:
    if score == 0:
        return "A (clean)"
    if score < 15:
        return "B (low risk)"
    if score < 35:
        return "C (review before use)"
    if score < 65:
        return "D (high risk)"
    return "F (do not install)"


def scan(root: Path) -> dict:
    base = root if root.is_dir() else root.parent
    findings: list[Finding] = []
    files = list(iter_files(root))
    for path in files:
        findings.extend(scan_file(path, base))
    findings.sort(key=lambda f: -SEVERITY_RANK[f.severity])
    score = risk_score(findings)
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in SEVERITY_WEIGHT}
    return {"target": str(root), "files_scanned": len(files),
            "findings": [asdict(f) for f in findings],
            "counts": counts, "risk_score": score, "grade": grade(score)}


def print_report(report: dict) -> None:
    print(f"Agent Skill Security Scan: {report['target']}")
    print(f"Files scanned: {report['files_scanned']}")
    c = report["counts"]
    print(f"Findings: critical={c['critical']} high={c['high']} "
          f"medium={c['medium']} low={c['low']}")
    print(f"Risk score: {report['risk_score']}/100  Grade: {report['grade']}")
    if not report["findings"]:
        print("\nNo risky patterns found. Still review skills manually before use.")
        return
    print()
    for f in report["findings"]:
        print(f"[{f['severity'].upper()}] {f['file']}:{f['line']} "
              f"({f['rule']}) {f['message']}")
        print(f"    OWASP: {f['owasp']}")
        print(f"    > {f['evidence']}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan agent skills / MCP configs for risky patterns.")
    parser.add_argument("path", help="Folder or file to scan")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--fail-on", default="critical",
                        choices=list(SEVERITY_RANK),
                        help="Exit 1 if a finding at/above this severity exists "
                             "(default: critical)")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2

    report = scan(root)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)

    threshold = SEVERITY_RANK[args.fail_on]
    worst = max((SEVERITY_RANK[f["severity"]] for f in report["findings"]),
                default=0)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
