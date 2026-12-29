---
name: supply-chain-security
description: Check the code you did not write: dependencies, build pipeline, and updates, before they check you.
---

# Supply Chain Security

## When to use

Use this when a project pulls in many packages, when a build
pipeline ships to customers, or after news of a compromised
package. Most of a modern app is other people's code. That
code arrives with your permissions.

## Inputs

- Dependency list with versions, including indirect ones
- Where packages come from: public registry, private mirror
- Build pipeline description: who can change it, what it can
  reach, what it signs or publishes
- Release process and who approves a release

## Workflow

1. Build the full inventory. Direct and indirect dependencies,
   with exact versions from the lock file. You cannot defend
   a list you do not have.
2. Match the inventory against known vulnerability data.
   Rank by whether the flawed code path is actually used
   and whether a fixed version exists.
3. Look for abandoned or hijack-prone packages: no releases
   in years, a single maintainer, install scripts that run
   code on download. Each is a risk decision, not just a
   version number.
4. Check names carefully. Typosquatted packages with names
   one letter off from the real one are a steady trick.
   Confirm every package is the one the team meant to add.
5. Pin versions and use the lock file in builds. A build that
   silently takes the newest release takes the newest attack
   too. Updates should be a reviewed change, not weather.
6. Review install and build scripts from dependencies. Code
   that runs at install time runs on developer machines and
   in CI with whatever rights those have.
7. Audit the pipeline itself. Who can edit pipeline files,
   who can approve runs from forks, and what secrets the
   build can read. A build with production keys is a
   production system.
8. Keep build rights narrow. The job that tests code should
   not hold the keys that publish releases. Split them.
9. Sign releases and verify signatures on update. Customers
   and servers should be able to prove an update came from
   you and was not swapped on the way.
10. Generate a software bill of materials for each release,
    so when the next package flaw is announced you can answer
    "are we affected" in minutes, not days.
11. Plan the bad day. If a package you use is compromised,
    who decides to pin back, who rotates build secrets, and
    how do customers hear about it? Write it down now.

## Output format

- Project, date, and inventory size: direct and indirect counts
- Known flaws that matter: package, version, used or not,
  fixed version, owner
- Risky packages: abandoned, single maintainer, install
  scripts, each with a keep, replace, or watch decision
- Pipeline findings: who can change it, what secrets it holds
- Signing and bill of materials state, in plain words
- Update policy agreed: how often, who reviews, how fast for
  security fixes

## Guardrails

- Never add a package to fix a finding without checking its
  own health first. The cure can carry the disease.
- Do not run install scripts from an untrusted package on a
  machine that holds real credentials.
- Treat build secrets like production secrets, because to an
  attacker they are.
- A green vulnerability scan today says nothing about
  tomorrow's disclosure. Rescanning is a schedule, not an event.
- If a package in use is confirmed compromised, treat it as
  an incident: rotate what it could reach, then rebuild.
