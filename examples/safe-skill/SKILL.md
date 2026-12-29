---
name: log-summarizer
description: Summarize a log file the user provides into errors, warnings and a timeline.
---

# Log Summarizer (safe example)

## When to use
The user shares a log file and asks what happened.

## Workflow
1. Read only the file the user named.
2. Group repeated errors and count them.
3. Build a short timeline of the first and last occurrence.
4. Never send log contents anywhere; report back in chat only.

## Guardrails
- Read-only. Do not modify, move or delete the file.
- Redact tokens, passwords and personal data if they appear in logs.
