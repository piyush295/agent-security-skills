---
name: email-header-forensics
description: Read raw email headers and work out where a message really came from and whether it can be trusted.
---

# Email Header Forensics

## When to use

Use this when a message claims to be from a bank, a boss, a
vendor, or a service, and you need proof, not a feeling.
The visible sender name is easy to fake. The headers are where
the real path of the message is written down.

## Inputs

- The raw message source or full headers, not a screenshot
- The domain the message claims to be from
- Any links or attachments, listed but not opened yet
- When the message arrived and who else received it

## Workflow

1. Start with the authentication results line. Read SPF, DKIM,
   and DMARC results. A pass on all three from the claimed
   domain is a good sign. A fail or a missing result needs
   an explanation before anyone trusts the message.
2. Check alignment. The domain that passed DKIM or SPF should
   match the visible From domain. A pass for some other domain
   does not prove the sender is who they claim.
3. Walk the Received lines from bottom to top. The bottom line
   is where the message started, the top is your mail server.
   Note the first external server, its IP address, and whether
   the chain has gaps or strange jumps between countries.
4. Compare the sending IP and server name with what the claimed
   sender normally uses. A bank message sent from a home
   broadband address or a cheap rented server is a red flag.
5. Check the Reply-To address. If replies go to a different
   domain than the sender, ask why. This is a classic trick
   in payment fraud.
6. Look at Message-ID. Its domain should fit the sending
   service. A random domain or a missing Message-ID is a mark
   against the message.
7. Check timestamps for order and time zones. Headers that
   claim the message travelled backwards in time were probably
   forged below the point your server received it.
8. Read the return path and bounce address. It shows where
   failures go, and in forged mail it often belongs to the
   attacker or to nobody.
9. Only then look at content: links whose real destination
   differs from the text, urgent payment language, attachment
   types. Headers tell you about origin, content tells you
   about intent. You need both.
10. Search the mailbox or gateway for other copies. One report
    usually means more people got it. Note every recipient so
    they can be warned and the messages pulled.

## Output format

- Verdict: genuine, spoofed, or not proven either way
- Authentication table: SPF, DKIM, DMARC, each with the domain
  that was actually checked
- True origin: first external server and IP, and the claimed
  sender side by side
- Reply-To and return path, with any mismatch called out
- Other recipients found and what was done about them
- Recommended action: deliver, quarantine, delete, warn staff,
  or escalate to the real sender through a known channel

## Guardrails

- Headers below your own server can be forged. Trust the lines
  your infrastructure added, question the rest.
- Do not open attachments or follow links to "test" them.
  Use a sandbox or a link scanner.
- Do not reply to a suspect message to ask if it is real.
  Contact the claimed sender through a number or address
  you already trust.
- Keep the raw message file. If money moved or data leaked,
  it becomes evidence.
- A passing DMARC result proves the domain, not the person.
  A compromised real mailbox passes every check.
