# Changelog

## 0.1.0 — 2026-12-29

First release.

- 12 security skills: SOC alert triage, phishing email analysis, log
  forensics, incident response, vulnerability prioritization, web
  pentest recon (authorized only), API security review, cloud security
  audit, malware triage, threat hunting, MCP server audit, and prompt
  injection defense.
- Scanner (`scanner/scan.py`): checks skill folders and MCP configs for
  pipe-to-shell downloads, credential access, hardcoded secrets, prompt
  injection phrases, wildcard permissions, exfiltration channels, and
  destructive commands. Text and JSON output, severity score, exit codes
  for CI. Standard library only, no network calls.
- Safe and risky examples so you can see both ends of the grade scale.
- Tests for the scanner, run in CI on every push.

