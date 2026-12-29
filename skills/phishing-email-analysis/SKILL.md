---
name: phishing-email-analysis
description: Check a suspicious email end to end, headers to links, and give a safe verdict users can act on.
---

# Phishing Email Analysis

## When to use

Use this when a user reports a strange email, or when a mail rule
flags a message that might be phishing. It covers fake invoices,
login lures, payment changes, and attachment tricks.
The goal is a clear answer: safe, suspicious, or confirmed bad,
plus what to do about copies already in other inboxes.

## Inputs

- The original message file, not a screenshot and not a forward
  of a forward. Screenshots hide the parts that matter.
- Full headers, if the message file is not available
- Who received it, and whether anyone clicked or replied
- Whether the sender is a known vendor, partner, or staff member
- Any matching reports from other users on the same day

Handle the file like evidence. Work on a copy, keep the original.

## Workflow

1. Read the subject and body first, but trust neither. Note what
   the mail wants the reader to do: click, pay, open, reply, log in.
2. Check the sender address letter by letter. Look for swapped
   letters, extra words, and lookalike domains that read fine
   at a glance.
3. Read the authentication results in the headers: SPF, DKIM,
   and DMARC. A fail on all three from a "bank" is a bad sign.
   A pass does not prove the mail is honest.
4. Compare the reply address with the sender address. Phishing
   often sends from one place and collects replies somewhere else.
5. Hover or extract every link without opening it. Write down
   the real destination domain. Shortened links and redirect
   chains need extra care, so note each hop you can see.
6. List attachments with file type and size. A double extension,
   a disk image, or a macro document from a stranger is high risk.
   Check the hash against known bad lists. Do not open it locally.
7. Search the mail system for other copies: same sender, same
   subject, same link domain. Count them before you report.
8. Check if anyone clicked, entered details, or paid. That answer
   changes the job from mail cleanup to incident response.
9. Decide the verdict and the cleanup: delete copies, block the
   sender domain, block the link domain, reset accounts if needed.
10. Tell the reporting user what you found in plain words, and
    thank them. People who get a clear answer report again.

## Output format

- Verdict: confirmed phishing / suspicious / looks legitimate
- Why: the three strongest signs, in plain language
- Sender and link domains: written out, defanged if shared widely
- Authentication results: SPF, DKIM, DMARC pass or fail
- Scope: how many inboxes got it, how many clicked, if known
- Actions taken: copies removed, domains blocked, accounts reset
- Actions still needed: owner and deadline for each

## Guardrails

- Never click links or open attachments on a work machine to
  "see what happens". Use a sandbox built for that.
- Never enter real credentials on a page linked from the mail,
  not even to test whether the page is fake.
- Do not forward the live message to other users as a warning.
  Send a description or a redacted screenshot instead.
- Treat payment change requests as fraud until a known contact
  confirms by phone on a number you already trust.
- Keep user mail private. Read only what the case needs, and
  do not share personal content in tickets or chats.
- If credentials were entered, escalate at once. Password reset
  and session revocation come before the write up.
