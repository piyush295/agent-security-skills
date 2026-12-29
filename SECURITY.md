# Security Policy

This repo is defensive tooling: skills for security work and a scanner
that flags risky patterns in other people's skills.

## Reporting a problem

If you find a flaw in the scanner (for example, a risky pattern it should
catch but misses), or a skill here that could cause harm if followed,
please open an issue with:

- what you found,
- a small example that shows it,
- what you expected instead.

Please do not include real credentials, private keys, or personal data in
an issue. Redact first, then share.

## Scope

- The scanner is pattern matching. A clean result is not a guarantee that
  a skill is safe. Always read a skill before giving an agent real access.
- Skills here assume you own the systems involved or have written
  authorization to test them. Using them against systems you do not own
  is on you, and it is not what this repo is for.
