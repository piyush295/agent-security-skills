---
name: threat-hunting
description: Hunt for signs of compromise in logs and endpoints you are authorised to inspect.
---

# Threat Hunting

## When to use

Use this when alerts are quiet but you want to check anyway, after a
near miss, or when new threat reports describe a technique your setup
might miss. Hunting is a planned search with a question, not random
log reading.

Only hunt in systems and data you own or are authorised to inspect.

## Inputs

- One clear hypothesis, for example: someone is abusing valid accounts
- Log sources available: sign-ins, endpoint alerts, DNS, proxy, mail
- Time window to search, usually the last 30 to 90 days
- Known good patterns: admin tools, backup jobs, software update hosts
- A place to record queries so the hunt can be repeated later

## Workflow

1. Write the hypothesis in one sentence. Name the behaviour, not just a
   tool. Tools change, behaviour is harder to hide.
2. List what that behaviour would look like in your logs. If it leaves no
   trace in what you collect, say so early. That is a finding too.
3. Start with identity. Look for sign-ins at odd hours, from new places,
   or with many failures before a success.
4. Check account changes: new admins, new keys, mailbox forwarding rules,
   and permissions granted outside normal change windows.
5. Look at endpoints for rare parent and child process pairs, office apps
   starting shells, and tools running from download or temp folders.
6. Review network data for long, regular connections to rare domains,
   large uploads to places the business does not use, and DNS names that
   look generated rather than human.
7. Search mail logs for lookalike sender domains and for rules that hide
   or forward messages quietly.
8. Compare against your known good list before calling anything bad.
   Admins and backup jobs do strange looking things on schedule.
9. For each real lead, build a small timeline: first seen, accounts and
   machines involved, and what happened next.
10. Decide: explained, needs monitoring, or likely compromise. If it looks
    like compromise, hand over to incident response and preserve evidence.
11. Turn what you learned into a detection rule or a log improvement, so
    the next hunt starts from a better place.
12. Record queries that found nothing as well. A clean result with a
    clear method is still useful work.

## Output format

- Hypothesis and time window searched
- Data sources used, and any gaps in coverage
- Leads found, each with timeline and evidence summary
- Verdict per lead: explained, watch, or escalate
- New detections or logging fixes suggested
- Follow-up hunts worth running next

## Guardrails

- Respect privacy rules. Hunt for attacker behaviour, not employee habits.
- Do not read personal mail or files to chase a weak lead.
- Avoid heavy queries that slow production systems. Test small first.
- Do not tip off a possible intruder by changing things mid-hunt without
  the incident lead agreeing.
- Keep raw logs with personal data in approved storage only.
- State confidence honestly. No evidence found is not proof of safety.
