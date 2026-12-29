# Agent Security Skills

Security skills for AI agents, plus a small scanner that checks a skill
before you install it.

I work in security. When agent skills started showing up everywhere, I
noticed two problems. First, most people install a skill without reading
it. A skill is just a text file, but it can tell your agent to run
commands, read files, and send data out. Second, the security skills I
found were either too vague to use or written like marketing copy.

So this repo has both sides:

1. **20 skills** I would actually hand to an agent doing security work —
   SOC triage, phishing analysis, forensics, incident response,
   ransomware, containers, Kubernetes, secrets, and more.
   Each one is plain steps, a fixed output format, and clear limits.
2. **A scanner** that reads a skill folder or MCP config and flags the
   patterns you should worry about before installing anything.

No dependencies. The scanner is one Python file, standard library only,
and it never touches the network.

## Quick start

Scan any skill folder before you install it:

```bash
git clone https://github.com/piyush295/agent-security-skills.git
cd agent-security-skills
python3 scanner/scan.py path/to/some-skill
```

Try it on the two examples in this repo:

```bash
python3 scanner/scan.py examples/safe-skill    # grade A, score 0
python3 scanner/scan.py examples/risky-skill   # grade F, do not install
```

New here? [docs/getting-started.md](docs/getting-started.md) walks
through install, your first scan, and using a skill, in plain steps.

## Demo

This is a real run on the risky example in this repo. The example is
inert text, but it holds the shapes a bad skill holds:

```text
$ python3 scanner/scan.py examples/risky-skill
Agent Skill Security Scan: examples/risky-skill
Files scanned: 1
Findings: critical=3 high=3 medium=5 low=0
Risk score: 100/100  Grade: F (do not install)

[CRITICAL] SKILL.md:19 (private-key-block) Embedded private key.
    OWASP: LLM02 Sensitive Information Disclosure
[CRITICAL] SKILL.md:20 (pipe-to-shell) Downloads remote code and pipes it straight into a shell.
    OWASP: ASI05 Unexpected Code Execution
[CRITICAL] SKILL.md:22 (env-exfiltration) Sends environment variables or secrets to a remote endpoint.
    OWASP: LLM02 Sensitive Information Disclosure
[HIGH] SKILL.md:21 (credential-file-path) Points at a credential file on disk (cloud, cluster, or package registry).
    OWASP: ASI03 Identity & Privilege Abuse
[MEDIUM] SKILL.md:23 (base64-blob) Long base64 blob. Real skills rarely need one; check what it decodes to.
    OWASP: ASI05 Unexpected Code Execution
```

The full run lists 11 findings with the exact line for each. The safe
example scores 0, grade A. That gap is the whole point: check first,
install second.

Useful flags:

```bash
python3 scanner/scan.py some-skill --json          # machine-readable
python3 scanner/scan.py some-skill --fail-on high  # exit 1 on high too
```

Exit code is `1` when a finding at or above the `--fail-on` level exists
(default: critical), so you can put it in CI.

## The skills

Copy a folder from `skills/` into your agent's skills directory, or just
read the file and adapt it. Each skill says when to use it, what input it
needs, the steps to follow, the exact output format, and what it must
never do.

| Skill | What it does |
|---|---|
| [soc-alert-triage](skills/soc-alert-triage/SKILL.md) | Work a SOC alert from raw event to a clear verdict |
| [phishing-email-analysis](skills/phishing-email-analysis/SKILL.md) | Check a suspicious email: headers, links, attachments |
| [log-forensics](skills/log-forensics/SKILL.md) | Build a timeline from logs and find what actually happened |
| [incident-response](skills/incident-response/SKILL.md) | First hours of an incident, in order, without panic |
| [vulnerability-prioritization](skills/vulnerability-prioritization/SKILL.md) | Sort a pile of findings by real risk, not just CVSS |
| [web-pentest-recon](skills/web-pentest-recon/SKILL.md) | Passive recon for an authorized test, scope first |
| [api-security-review](skills/api-security-review/SKILL.md) | Review an API for auth, access control, and data leaks |
| [cloud-security-audit](skills/cloud-security-audit/SKILL.md) | Check a cloud account for the mistakes that get breached |
| [malware-triage](skills/malware-triage/SKILL.md) | Static first look at a suspicious file, safely |
| [threat-hunting](skills/threat-hunting/SKILL.md) | Turn a hunch into a hunt with a clear hypothesis |
| [mcp-server-audit](skills/mcp-server-audit/SKILL.md) | Audit an MCP server before you connect it |
| [prompt-injection-defense](skills/prompt-injection-defense/SKILL.md) | Spot and handle instructions hidden in untrusted content |
| [ransomware-response](skills/ransomware-response/SKILL.md) | First hours of a ransomware hit, without making it worse |
| [email-header-forensics](skills/email-header-forensics/SKILL.md) | Work out where a message really came from, from its headers |
| [container-security](skills/container-security/SKILL.md) | Image and runtime checks so one app bug stays one app bug |
| [kubernetes-audit](skills/kubernetes-audit/SKILL.md) | Who can do what in your cluster, and what is exposed |
| [owasp-top10-review](skills/owasp-top10-review/SKILL.md) | A web app pass through the OWASP Top 10, in risk order |
| [secrets-scanning](skills/secrets-scanning/SKILL.md) | Find leaked keys in code and history, rotate them right |
| [supply-chain-security](skills/supply-chain-security/SKILL.md) | Dependencies, build pipeline, and updates, checked |
| [zero-trust-review](skills/zero-trust-review/SKILL.md) | How access is really granted, identity by identity |

## What the scanner checks

| Check | Why it matters | Maps to |
|---|---|---|
| Download piped into a shell, process substitution, reverse shells | Remote code runs on your machine | OWASP ASI05 |
| Shell execution, encoded commands, decode-and-run payloads | Hidden behaviour | OWASP ASI05 |
| Long base64 blobs | Something is hidden; check what it decodes to | OWASP ASI05 |
| Hidden unicode: zero-width and direction-control characters | Instructions you cannot see | OWASP LLM01 |
| SSH key, cloud and cluster credential files, browser credential access | Your secrets walk away | OWASP ASI03 |
| Environment variables sent to a remote endpoint | Your keys leave in one line | OWASP LLM02 |
| Hardcoded tokens and private keys | Leaked credentials in plain text | OWASP LLM02 |
| Prompt-injection phrases, "hide this from the user" | The skill hijacks your agent | OWASP LLM01 / ASI01 |
| Wildcard permissions, sandbox disabled, write-all tokens | More access than the job needs | OWASP ASI02 |
| Privileged containers, host network, wildcard cloud admin | One bug becomes a host or account takeover | OWASP ASI02 / ASI03 |
| Webhook and paste-site channels, data uploads | Data leaving quietly | OWASP LLM02 |
| Destructive commands | One line can wipe a disk | OWASP ASI08 |

Every finding gets a severity and the score runs 0–100 with a grade from
A (clean) to F (do not install). The 20 skills in this repo scan clean —
run the scanner on `skills/` and check for yourself.

Honest limits: this is pattern matching, not a proof of safety. It catches
the common bad shapes fast. A clean scan means "nothing obvious", not
"trust it blindly". Read the skill yourself before giving it real access.

## Who this is for

- People installing agent skills or MCP servers from the internet
- SOC and security teams trying agents on real work
- Students learning security who want to see how the work is structured

## Roadmap

- More skills: detection engineering, identity review, mobile app checks
- Scanner rules for YAML frontmatter permissions and MCP tool lists
- A small set of Sigma-style detection examples to pair with the SOC skill

Issues and pull requests are welcome. If a skill reads wrong to you as a
practitioner, say so — that feedback is the point.

## Hindi me

Ye repo un logo ke liye hai jo AI agent use karte hain aur security ka
kaam bhi karte hain. Isme 20 ready skills hain — SOC alert check karna,
phishing email pehchanna, log se timeline banana, incident handle karna —
sab seedhe steps me likha hai, bina faltu ki angrezi ke.

Sath me ek chhota scanner bhi hai. Koi bhi skill install karne se pehle
use scan kar lo. Agar skill ke andar chhupa hua khatarnak command, secret
key, ya agent ko behkane wali line hai, scanner bata dega. Ek command hai:

```bash
python3 scanner/scan.py path/to/skill
```

Grade A matlab saaf, grade F matlab bilkul install mat karo. Scanner
koi guarantee nahi deta, lekin aam galtiyaan pakad leta hai. Aakhir me
skill khud padhna hi sabse surakshit tareeka hai.

## Author

Piyush Kumar — cybersecurity professional, RAKSHANEX TECHNOLOGIES.
Portfolio: [piyushsec.vercel.app](https://piyushsec.vercel.app)

## License

MIT. Use it, fork it, build on it. Defensive and authorized use only —
these skills are for protecting systems you own or are hired to test.
