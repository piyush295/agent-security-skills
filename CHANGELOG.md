# Changelog

## 0.2.0 — 2026-12-29

- 8 new skills, 20 in total: ransomware response, email header
  forensics, container security, Kubernetes audit, OWASP Top 10
  review, secrets scanning, supply chain security, and zero
  trust review.
- Scanner checks added: downloads run through process
  substitution, PowerShell download-and-execute, decode-and-run
  payloads, long base64 blobs, hidden unicode (zero-width and
  direction-control characters), cloud and cluster credential
  file paths, environment variables sent to a remote endpoint,
  privileged containers, and wildcard cloud or cluster admin
  rights. Write-all token permissions and world-writable
  folders are now flagged too.
- Risky example extended with the new patterns, and the README
  now shows a real demo run against it.
- New guide: `docs/getting-started.md` covers install, your
  first scan, and how to use a skill.
- Tests grew with the new checks, including a test that all
  20 skills in this repo scan clean.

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
