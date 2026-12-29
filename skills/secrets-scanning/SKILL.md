---
name: secrets-scanning
description: Find leaked keys and passwords in code, history, and build files, then handle them like the incidents they are.
---

# Secrets Scanning

## When to use

Use this when a repo is about to go public, after a team member
leaves, on a regular schedule, or when a key is suspected leaked.
A secret in code is not a code smell. It is a credential anyone
with the code can use.

## Inputs

- Repo list, including private ones, and their history depth
- Which services the team uses: cloud, payments, mail, chat
- Where real secrets are supposed to live: the vault or
  secret manager in use
- Who can rotate each kind of key, and how fast

## Workflow

1. Scan the current code first with a dedicated scanner.
   Look for cloud keys, tokens, private keys, connection
   strings, and passwords in config files and scripts.
2. Scan the full history, not just the latest commit. Deleting
   a key in a new commit leaves it readable in the old one.
   History is where most leaks hide.
3. Check the places people forget: build scripts, CI config,
   container files, notebooks, test fixtures, documentation
   examples, and old branches and tags.
4. Check environment files and local config that got committed
   by accident. They are the single most common leak.
5. For each hit, decide if it is real. Test values, placeholders,
   and revoked keys still get recorded, but real live keys
   jump the queue.
6. Treat every real secret as exposed. Rotate or revoke it
   first, then clean the code. Cleaning first and rotating
   later leaves a working key in old copies.
7. Work out who could have seen it. Public repo, shared
   archive, former contractor: the audience decides whether
   this is a cleanup or an incident.
8. Check usage logs for the leaked key where the provider
   allows it. Strange locations or sudden volume mean the
   key was used, and the case becomes an incident.
9. Move the replacement secret into the vault or secret
   manager and wire the app to read it from there. A new key
   pasted back into code restarts the same problem.
10. Add prevention: pre-commit scanning for developers, a
    scanner in CI that blocks merges, and push protection on
    the host where available.
11. Purge history only after rotation, and warn the team that
    clones and forks still hold the old copies. Rotation is
    the real fix, history rewrite is housekeeping.

## Output format

- Repos scanned, history depth, and date
- Findings table: service, file and commit, real or test
  value, who could have seen it
- For each real secret: rotated or not, when, and by whom
- Usage check result: clean, suspicious, or not available
- Prevention added: hooks, CI gate, push protection
- Leftovers: forks, archives, or docs still holding copies

## Guardrails

- Never copy a found secret into a report, ticket, or chat.
  Name the service and location, mask the value.
- Do not test a leaked key by using it against the real
  service beyond the minimum the owner approves.
- Rotate first, clean second, always in that order.
- A scanner finding nothing is not proof. Scanners miss
  custom formats, so also grep for the team's own key shapes.
- If a leaked key shows signs of use, hand over to incident
  response. Do not keep tidying quietly.
