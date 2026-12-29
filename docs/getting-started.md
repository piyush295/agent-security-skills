# Getting Started

Plain steps. Five minutes and you will have scanned your first
skill and used one of the skills in this repo.

## What you need

- Python 3.8 or newer. Check with `python3 --version`.
- Git, if you want to clone. A downloaded zip works too.
- Nothing else. The scanner uses only the Python standard
  library and never touches the network.

## Install

```bash
git clone https://github.com/piyush295/agent-security-skills.git
cd agent-security-skills
```

That is the whole install. There is no package to add and no
account to make.

## Your first scan

Run the scanner on the two examples that ship with the repo:

```bash
python3 scanner/scan.py examples/safe-skill
python3 scanner/scan.py examples/risky-skill
```

The safe one scores 0 out of 100, grade A. The risky one scores
100, grade F, and the scanner lists every problem with the file
and line number, so you can open the file and see it yourself.

Now scan something real. Point the scanner at any skill folder
or MCP config you were about to install:

```bash
python3 scanner/scan.py path/to/some-skill
```

How to read the result:

- **Grade A** means no risky patterns were found. It does not
  mean "proven safe". Still read the skill before you give it
  real access.
- **Grade B or C** means read every finding and decide with
  your eyes open. Some findings are fine in context.
- **Grade D or F** means do not install it until you understand
  every line the scanner flagged. A skill that downloads code
  into a shell or reads your credential files has to earn
  serious trust first.

Useful flags:

```bash
python3 scanner/scan.py some-skill --json          # machine-readable output
python3 scanner/scan.py some-skill --fail-on high  # fail on high findings too
```

The exit code is 1 when a finding at or above the `--fail-on`
level exists, and 0 when clean. That makes it easy to put in
CI, so a risky skill cannot sneak into your repo unnoticed.

## Using a skill

Each skill is one folder under `skills/` with a single
`SKILL.md` file inside. Two ways to use one:

1. **Copy the folder** into your agent's skills directory.
   Most agent tools pick it up from there. The frontmatter at
   the top of the file tells the agent when the skill applies.
2. **Read it and adapt it.** Paste the workflow into your own
   notes or prompt. The skills are plain steps, a fixed output
   format, and clear limits. Change them to fit your team.

Start with one that matches your day:

- SOC or blue team work: `soc-alert-triage`, then
  `incident-response`.
- Suspicious mail: `phishing-email-analysis`, and
  `email-header-forensics` when you need proof of origin.
- Before installing anything from the internet:
  `mcp-server-audit` and `prompt-injection-defense`, plus the
  scanner on the folder itself.
- Cloud and platform: `cloud-security-audit`,
  `container-security`, `kubernetes-audit`.
- Code and releases: `secrets-scanning`,
  `supply-chain-security`, `owasp-top10-review`.

## A good habit

Scan first, read second, install third. The scanner catches
the common bad shapes in a second. Your own reading catches
the rest. Neither step alone is enough, and together they
take less time than cleaning up after one bad install.

## Where to go next

- The full skill list and scanner checks are in the
  [README](../README.md).
- Found a pattern the scanner should catch, or a skill that
  reads wrong in practice? Open an issue. Real-world feedback
  is how this gets better.
