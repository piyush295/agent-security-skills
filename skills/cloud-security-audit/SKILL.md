---
name: cloud-security-audit
description: Check a cloud account you own for public exposure, weak identity settings, and missing logs.
---

# Cloud Security Audit

## When to use

Use this when you take over an account, before a customer security review,
after a team change, or on a regular monthly pass. It works for AWS, Azure,
Google Cloud, and smaller providers. The names differ, the ideas are same.

Only audit accounts you own or where the owner gave you written permission.

## Inputs

- Account or project list, and which ones hold production data
- Read-only access where possible, so the audit cannot break anything
- List of people and services that should have access
- Regions in use, and regions nobody should be using
- Known public services, so you can tell planned exposure from surprises

## Workflow

1. Confirm who can sign in. List human users, service accounts, and access
   keys. Flag keys nobody recognises and accounts for people who left.
2. Check multi-factor authentication. It should be on for every human,
   with no exceptions for admins.
3. Review admin rights. Count how many identities have full admin. Each
   one needs a clear reason. Suggest narrower roles for daily work.
4. Look for public storage. Check buckets and file shares for public read
   or public write. Open one sample object to confirm, then stop.
5. Review network rules. Find rules that allow traffic from anywhere,
   especially to databases, remote access ports, and admin panels.
6. List public IP addresses and load balancers. Match each one to a known
   service. Anything unknown gets flagged for the owner.
7. Check encryption. Storage, disks, snapshots, and backups should be
   encrypted. Note where the keys live and who can use them.
8. Check backups. Confirm they exist, they are recent, and someone has
   actually restored one in a test. An untested backup is a hope.
9. Turn your eye to logging. Audit logs should cover all regions, go to a
   place normal admins cannot quietly edit, and stay long enough to be
   useful after an incident.
10. Look for old and forgotten resources: test servers, unused snapshots,
    old container images, and domains pointing at dead services.
11. Check spending alerts and quotas. A sudden bill is often the first
    sign someone else is using the account.
12. Review sharing settings. Snapshots, images, and databases shared with
    outside accounts need a named reason and an expiry.
13. Group findings by risk, not by service. Public data and weak identity
    come before tidy-up items.

## Output format

- Account name, date, and who ran the audit
- Summary in five lines or less: biggest risks first
- Findings table: title, severity, resource, region
- For each finding: what you saw, why it matters, suggested fix
- List of things checked and found fine, so gaps are clear
- Items you could not check and what access you would need

## Guardrails

- Read first, change nothing during the audit unless the owner asks.
- Never download customer data to prove a point. A file name is enough.
- Do not create new admin users or keys for convenience.
- Treat any secret you find as exposed. Tell the owner to rotate it, and
  do not copy it into the report.
- If you find signs of active misuse, stop tidying and tell the owner at
  once. Preserve logs before anything is changed.
