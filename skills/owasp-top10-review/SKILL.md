---
name: owasp-top10-review
description: Walk a web app through the OWASP Top 10 with plain checks you can actually run, in order of real risk.
---

# OWASP Top 10 Review

## When to use

Use this for a first security pass over a web app you own or
are hired to test, before a deeper test. It follows the OWASP
Top 10 list so nothing big is skipped, but each item is a
practical check, not theory.

Only test apps you own or have written permission to test.

## Inputs

- App address, test accounts for each role, and scope limits
- What data the app holds and who uses it
- Known stack: framework, database, hosting
- Rules for the test: hours, rate limits, off-limit areas

## Workflow

1. Broken access control. Log in as a low user and try to open
   admin pages and other users' records by changing IDs in
   addresses. The server must refuse, not just hide the links.
2. Cryptographic failures. Check that traffic uses modern TLS,
   passwords are hashed with a slow algorithm, and sensitive
   data is not sitting in plain text in the database, logs,
   or browser storage.
3. Injection. In search boxes, filters, and forms, test whether
   input is treated as data or as commands. Use safe test
   strings, watch errors, and stop at proof. Parameterised
   queries are the fix to recommend.
4. Insecure design. Look for flows with no rate limit, password
   reset links that never expire, and business rules enforced
   only in the browser. Attackers skip the browser.
5. Security misconfiguration. Default accounts, directory
   listings, verbose error pages, open admin panels, and
   missing security headers all belong here. Check what a
   stranger can see without logging in.
6. Vulnerable components. List frameworks and libraries with
   versions and match them against known flaws. Old components
   with public exploits are the cheapest way in.
7. Authentication failures. Test password rules, lockout or
   delay after failed logins, session timeout, and whether
   sessions die on logout and password change.
8. Software and data integrity. Check how updates and plugins
   are fetched and verified, and whether user data is turned
   back into objects without checks on the server.
9. Logging and monitoring. Ask what gets logged, where it goes,
   and who looks at it. Failed logins and access refusals
   should be visible. No logs means breaches stay invisible.
10. Server-side request forgery. Where the app fetches a
    address the user supplies, test whether it can be pointed
    at internal services or the cloud metadata address. Use
    a controlled test address you own.
11. For every finding, write the proof in the smallest safe
    form: the request, the response, and the impact in plain
    words. Then suggest the standard fix, not a clever one.

## Output format

- App, date, tester, and scope actually covered
- Summary table: Top 10 item, verdict, worst finding
- Findings by severity: title, where, proof, impact, fix
- Areas checked and found fine, named one by one
- What was out of scope or could not be checked, and why

## Guardrails

- Stay inside the written scope. Other customers' data is
  never a test target.
- Prove access, do not take data. One record you should not
  see is proof enough. Stop there and report.
- No load or denial-of-service testing unless it is agreed
  in writing with a time window.
- Test accounts and test data only. Clean up what you created
  and say what you left behind.
- Report critical findings the same day, not at the end of
  the engagement.
