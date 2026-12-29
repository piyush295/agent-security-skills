---
name: ransomware-response
description: First hours of a ransomware hit. Contain the spread, protect backups, and do not make the damage worse.
---

# Ransomware Response

## When to use

Use this when files are being encrypted, a ransom note has appeared,
or many machines are failing at the same time in the same way.
The first hours decide how much you lose. Speed matters, but the
wrong speed, like wiping machines or paying in panic, makes it worse.

## Inputs

- Where it was first seen and when, in plain words
- Which systems, file shares, and accounts are affected so far
- Whether backups exist, where they live, and when one was last
  restored in a test
- Who leads the response and who can approve shutdowns
- Cyber insurance details and legal contacts, if any

## Workflow

1. Start a case record and a timeline. Write down every action
   and time from the first minute. Memory gets fuzzy fast.
2. Confirm it is encryption and not a broken update or disk
   failure. Check a few files: renamed extensions, a ransom note,
   files that no longer open.
3. Cut the spread. Isolate affected machines from the network.
   If shares are being encrypted, take the file servers offline
   or block write access. A short outage beats a full encryption.
4. Protect backups before anything else. Disconnect or lock
   backup storage so the attacker cannot reach it. Check whether
   backups were already deleted or encrypted.
5. Disable compromised accounts and revoke sessions. Ransomware
   usually arrives with stolen credentials, and the attacker may
   still be inside watching.
6. Preserve evidence. Keep the ransom note, sample encrypted
   files, and logs. Note wallet addresses and contact details in
   the note, but do not contact the attacker on your own.
7. Scope the damage. Which hosts, shares, and databases are hit?
   Was data copied out before encryption? Check large outbound
   transfers in the days before. Many groups now steal first and
   encrypt second.
8. Find the entry point. Phishing mail, exposed remote access,
   unpatched edge device, weak password. You must close it before
   recovery, or the second visit comes during the rebuild.
9. Decide the recovery path with leadership and legal: restore
   from backups, rebuild clean, or use a known decryptor if one
   exists for this family. Check public decryptor libraries
   before anyone talks about paying.
10. Restore in order of business need, on clean systems, with
    new passwords and keys. Watch restored systems closely for
    the first days.
11. Handle notifications properly. Customers, regulators, and
    insurers may need notice within set deadlines. Legal leads
    this, not the technical team guessing.
12. After recovery, write the review: entry point, dwell time,
    what contained it, what slowed you down, and fixes with
    owners and dates.

## Output format

- Status: spreading / contained / scoping / recovering / closed
- Affected systems and data, in plain words, updated as you learn
- Backup state: safe, damaged, or unknown, and last good restore point
- Whether data theft is suspected, confirmed, or ruled out
- Decisions needed from leadership, with options and trade-offs
- Next update time and who owns each open task

## Guardrails

- Never pay or negotiate on your own. That is a leadership and
  legal decision, and in some places it breaks sanctions law.
- Do not wipe or reimage before evidence is preserved, unless
  active encryption forces it. If it does, log why.
- Do not restart encrypted machines again and again hoping they
  heal. Each boot can finish the encryption.
- Keep the ransom note and samples. They identify the family,
  and the family decides whether a free decryptor exists.
- Say plainly what is unknown. "We do not know yet whether data
  was taken" is an honest answer. A false all-clear is not.
