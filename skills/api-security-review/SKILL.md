---
name: api-security-review
description: Review an API you own or are allowed to test for auth, access control, and data exposure problems.
---

# API Security Review

## When to use

Use this before a release, after a big change to routes or auth, or when a
new partner or mobile app starts calling the API. It also fits when someone
reports odd behaviour, like seeing another account's data.

Only test systems you own or where you have written permission. Stay inside
the agreed scope, accounts, and time window.

## Inputs

- Base URL or local build, plus the environment name (staging is best)
- Route list, OpenAPI file, or Postman collection if you have one
- Two test accounts at different levels, for example a normal user and admin
- Notes on what data is sensitive: payments, personal data, internal IDs
- Any rate limits, allow lists, or rules the owner gave you

## Workflow

1. List every route you can find. Check docs, client code, and traffic from
   the real app. Note method, path, and whether login is needed.
2. Mark which routes change data. Those get checked first.
3. Test login properly. Try wrong passwords, expired sessions, and tokens
   from a logged out session. Confirm the server rejects them.
4. Check object access with two accounts. Take an ID from account A and ask
   for it while logged in as account B. Try read, update, and delete.
5. Check function access. Call admin-only routes as a normal user. Do not
   trust the UI hiding a button. The server must block it.
6. Look at what fields come back. Responses often include extra fields like
   internal flags, hashes, or other users' details. Flag anything the
   client does not need.
7. Send extra fields in create and update requests. See if the server
   accepts things like role, balance, or owner that the client should
   never set.
8. Check input handling. Send very long values, wrong types, negative
   numbers, and duplicate fields. The API should return a clean error,
   not a stack trace or a half-saved record.
9. Test rate limits on login, password reset, search, and export routes.
   Note the limit and whether it is per account, per IP, or not there.
10. Check file upload and download routes. Confirm file type checks happen
    on the server and that downloads check ownership every time.
11. Review error messages. They should help the client without naming
    tables, file paths, library versions, or whether an account exists.
12. Check transport and headers. HTTPS everywhere, sensible cookie flags,
    and no sensitive data in URLs where it lands in logs.
13. Write down each finding with the exact request, the response, and why
    it matters. Retest after a fix with the same steps.

## Output format

- Short summary: what was tested, what was not, and the date
- Findings table: title, severity, route, account used
- For each finding: steps to reproduce, expected result, actual result
- Evidence with secrets and personal data removed
- Fix suggestion in plain words, plus a retest note
- Open questions for the owner, kept separate from confirmed findings

## Guardrails

- Never test production with destructive actions. Use test data you created.
- Stop if you reach real user data you were not meant to see. Note where
  you stopped and tell the owner.
- Do not brute force real accounts or try to lock people out.
- Keep request volume low enough that the service stays up for others.
- Store notes and captures somewhere private. Remove tokens before sharing.
- Report what you proved, not what you suspect. Label guesses as guesses.
