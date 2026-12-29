---
name: zero-trust-review
description: Review how access is really granted, identity by identity, instead of trusting the network and hoping.
---

# Zero Trust Review

## When to use

Use this when a company says "inside the network means trusted"
and you want to check what that belief costs. The idea is
simple: every request proves who it is and that it may do
what it asks, wherever it comes from.

## Inputs

- List of systems, apps, and data stores that matter
- How people and services sign in today
- Network map: offices, cloud accounts, remote access paths
- Who owns identity, devices, and network rules

## Workflow

1. Inventory the doors. Every way in: remote access, cloud
   consoles, admin panels, databases, build systems. A door
   nobody listed is a door nobody guards.
2. Check identity strength. Multi-factor authentication on
   every human account, phishing-resistant methods for admins,
   and no shared accounts anywhere.
3. Review service identities. Each service gets its own
   identity with narrow rights and short-lived credentials.
   One shared key across ten services means one leak opens ten.
4. Test the flat network assumption. From a normal user
   position, what can be reached: file shares, databases,
   admin ports? Reachable is not the same as allowed, and
   the gap is your finding list.
5. Check device trust. Managed, patched, encrypted devices
   should get more access than unknown ones. If any laptop
   with a password reaches production, say so plainly.
6. Review authorisation per app, not just sign-in. Being a
   valid employee should not mean valid for every record.
   Access checks belong on the server, per request.
7. Look at standing admin rights. Permanent broad rights
   should shrink to just-in-time elevation with approval
   and a time limit. Count how many people hold the keys
   on a normal Tuesday.
8. Check segmentation between environments. Development
   should not reach production data, and a breach in a
   test system should stay a test system problem.
9. Review logs. Sign-ins, elevation, and access refusals
   should land in one place someone actually watches.
   Zero trust without visibility is just hope with diagrams.
10. Pick the first three fixes by risk cut per effort.
    Usually: multi-factor everywhere, kill shared accounts,
    and fence the database from the user network.

## Output format

- Scope: systems and identity stores reviewed, date
- Door inventory: entry points found, guarded or not
- Findings by severity: what, who is affected, the fix
- Standing admin count today and the target after elevation
  is time-bound
- Network reach results in plain words: from where, to what
- Roadmap: first three fixes with owners and rough effort

## Guardrails

- This is a review, not a product purchase. Name the gap
  before anyone names a vendor.
- Do not lock people out mid-review. Changes to access go
  through owners with a rollback plan.
- Test reach with permission and test accounts. Finding a
  path is proof; walking it into real data is not needed.
- Keep personal data out of the report. Patterns and counts
  make the point without naming and shaming.
- Zero trust is a direction, not a switch. Report progress
  honestly instead of declaring victory at the first tool.
