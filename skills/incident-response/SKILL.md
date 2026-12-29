---
name: incident-response
description: Run an incident in order: contain, scope, remove, recover, and write it up without the panic.
---

# Incident Response

## When to use

Use this when something is confirmed bad or very likely bad:
compromised accounts, malware on real systems, data exposure,
or a service taken down on purpose.
It gives the work an order so the loudest problem does not eat
the whole response. Small case or big case, the order holds.

## Inputs

- What triggered the incident and when it was first seen
- Systems, accounts, and data known or suspected to be involved
- Who is in charge, who talks to leadership, who talks to users
- What access you have: identity admin, endpoint tools, cloud
  console, network controls
- Legal, privacy, or customer notice duties that may apply
- Backups: where they are and when they were last tested

Name one incident lead early. Two leads means no lead.

## Workflow

1. Open a case record and a single timeline. Every action, time,
   and decision goes in it, starting now, not from memory later.
2. Confirm the incident is real with the smallest check that
   settles it. Do not rebuild servers on a hunch.
3. Contain first, in the least destructive way that works:
   disable accounts, revoke sessions, isolate hosts from the
   network, block bad domains at the edge.
4. Preserve evidence before cleanup: disk images where needed,
   memory if the tooling supports it, and log exports. Wiping
   first and asking questions later helps only the attacker.
5. Scope it. Find every host, account, and mailbox touched.
   Assume the first system you found is not the only one.
6. Work out how they got in. If you cannot close the entry
   point, cleanup is just a pause between visits.
7. Remove access and bad code: reset credentials, rotate keys
   and secrets the attacker could have seen, remove persistence
   such as new accounts, tasks, and mailbox rules.
8. Recover in stages. Bring systems back clean, watch them
   closely for a set period, and keep the old evidence aside.
9. Communicate on a schedule, even when the update is "no change".
   Silence is where rumors grow. Keep user messages plain and
   free of blame.
10. Close with a review within a week: what happened, what
    worked, what was slow, and what changes get owners and dates.

## Output format

During the incident, keep a running brief:

- Status: contained / scoping / cleaning / recovering / closed
- Impact so far: systems, accounts, data, in plain words
- Timeline of key events and actions, with times
- Decisions made and who approved them
- Open risks and unknowns, stated honestly
- Next update time and who owns each open task

After closure, add root cause, lessons, and follow up actions.

## Guardrails

- Do not wipe, reimage, or delete before evidence is preserved,
  unless active harm forces your hand. If it does, log why.
- Do not tip off a suspected insider or attacker with careless
  messages. Coordinate account actions with the incident lead.
- Never promise users or leadership that data is safe before
  scoping supports that claim.
- Keep personal data and secrets out of broad chat channels.
  Use the case record with the right access list.
- Respect legal and privacy duties. If notice may be required,
  get the right people involved early, not after recovery.
- Look after the team. Tired people make the mistakes that turn
  one incident into two. Rotate shifts on long cases.
