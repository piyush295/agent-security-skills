---
name: soc-alert-triage
description: Triage SOC alerts fast, separate real incidents from noise, and write a clear verdict with next steps.
---

# SOC Alert Triage

## When to use

Use this when an alert lands in the queue and someone needs a quick,
honest answer: is this real, how bad is it, and what happens next.
It works for EDR, SIEM, firewall, identity, and cloud alerts.
Do not use it to close alerts you have not actually looked at.
Speed matters, but a wrong close is worse than a slow one.

## Inputs

Ask for these before you start, and note what is missing:

- The raw alert: rule name, time, severity, and the full event text
- Host name, user account, and IP addresses involved
- The process tree or command line, if the alert has one
- Recent alerts on the same host or user in the last 7 days
- Whether the host is a server, a workstation, or a critical system
- Any known change window, patch job, or admin activity at that time

If half of this is missing, say so in the output. Do not guess.

## Workflow

1. Read the alert twice. Write down in plain words what actually
   happened, not what the rule name claims happened.
2. Check the basics first: is the time zone right, is the host real,
   is the user a person or a service account.
3. Look at the parent process and the user context. A tool run by
   an admin during a change window is a different story from the
   same tool run by a normal user at 3 in the morning.
4. Search for the same file hash, domain, or IP across other hosts.
   One host is a case. Ten hosts is an incident.
5. Check if the file or domain is known good. Use your allow list,
   vendor notes, and past closed tickets before you call it bad.
6. Check what happened right after the alert. Did the process
   connect out, write files, create accounts, or stop? The follow
   up activity usually decides the verdict.
7. Rate it: true positive, false positive, or needs more data.
   Pick one. "Maybe" is not a verdict, it is a task list.
8. If it is real, set severity by impact, not by the rule score.
   A stolen admin login beats a blocked port scan every time.
9. Write the ticket so the next analyst can pick it up cold:
   what you saw, what you checked, what you did not check.
10. Hand off or escalate with a named owner and a time. An alert
    with no owner is an alert nobody is working on.

## Output format

Keep it short and in this order:

- Verdict: true positive / false positive / needs more data
- Severity: critical / high / medium / low, with one line why
- What happened: 3 to 5 plain sentences, no rule-name copy paste
- Evidence checked: the searches and records you actually looked at
- What is still unknown: gaps that could change the verdict
- Next steps: numbered, each with an owner and a deadline
- Ticket links or case IDs for related alerts, if any

## Guardrails

- Never close an alert just to clear the queue or hit a target.
- Never mark something false positive because it fired before.
  Attackers reuse noisy tools on purpose.
- Do not run unknown files or visit suspicious links to test them.
  Use a sandbox or a reputation lookup instead.
- Do not share host names, user names, or case details outside
  the team channels approved for incident work.
- If you see signs of active harm, stop triaging and escalate
  to incident response right away.
- If the data is not there, say the data is not there. A clear
  gap is useful. A made up answer is not.
