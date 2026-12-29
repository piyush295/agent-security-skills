# Contributing

Thanks for looking. This repo stays useful if the skills read like real
security work, so a few ground rules:

## Adding or fixing a skill

- One skill per folder: `skills/<name>/SKILL.md`
- Frontmatter with `name` and a one-line `description`
- Sections: When to use, Inputs, Workflow, Output format, Guardrails
- Write plain. Short sentences. Steps a working analyst would follow.
- Defensive and authorized use only. Anything that needs permission must
  say so up front.
- Run the scanner on your skill before opening a PR. It should come back
  clean, or your PR should explain each finding:

      python3 scanner/scan.py skills/<name>

## Scanner rules

New rules go in `scanner/scan.py` with a test in `scanner/tests/`.
Keep false positives low — a scanner that cries wolf gets ignored.
Show the pattern, the severity, and which OWASP item it maps to.

## Pull requests

- Small and focused beats big and mixed.
- Say what you changed and why, in your own words.
- Tests must pass: `python3 -m unittest discover -s scanner/tests`

Found a mistake in a skill? Open an issue. Practitioner feedback is
exactly what this repo needs.
