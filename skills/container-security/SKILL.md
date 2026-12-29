---
name: container-security
description: Check container images and runtime settings for the mistakes that turn one app bug into a host takeover.
---

# Container Security

## When to use

Use this when reviewing a Dockerfile, an image before release,
or a running container setup you own. Containers feel isolated,
but a careless setting hands the app the keys to the host.

## Inputs

- The Dockerfile and the image name and tag
- How it runs: compose file, run command, or orchestrator spec
- What the app needs: ports, volumes, network reach, secrets
- Who builds the image and where it is stored

## Workflow

1. Check the base image. It should be a known, maintained image,
   pinned to a version or digest, not floating on the latest tag.
   Small bases mean fewer packages to patch.
2. Scan the image for known vulnerabilities and read the report
   by severity and fix availability. A critical flaw with a fix
   ready is a rebuild today, not a ticket for next month.
3. Read the Dockerfile top to bottom. Look for packages installed
   without versions, scripts fetched from the internet during
   build, and build tools left in the final image.
4. Check which user the container runs as. It should be a plain
   non-root user created in the image. Root inside the container
   is one kernel bug away from root on the host.
5. Look for privileged mode, added Linux capabilities, and
   host network or host process sharing. Each one needs a hard
   reason. Most apps need none of them.
6. Review mounts. Host folders mounted read-write, above all
   the container runtime socket, give the app control of the
   host. The runtime socket should almost never be mounted.
7. Check secrets. They belong in a secrets store or mounted
   files with tight rights, never baked into image layers or
   passed as plain build arguments. Layers are history, and
   history can be read by anyone who pulls the image.
8. Review exposed ports and network rules. The container should
   reach only the services it needs. A web app that can reach
   the internal admin network is a bridge waiting to be used.
9. Check resource limits. Memory and CPU caps stop one runaway
   or hijacked container from starving everything else.
10. Confirm the filesystem is read-only where possible, with
    small writable paths only where the app truly writes.
11. Check logging and health checks. If the container is
    compromised, its logs are your first evidence. They should
    leave the container, not die with it.
12. Verify image signing and provenance if your pipeline
    supports it, so you know the image you run is the image
    you built.

## Output format

- Image name, tag or digest, and date checked
- Findings by severity: what, where in the build or run config,
  why it matters, and the fix in one or two lines
- Vulnerability summary: counts by severity, and the few that
  are reachable and fixable now
- Settings checked and found fine, so gaps are visible
- Anything you could not check and what access you would need

## Guardrails

- Only review images and hosts you own or are hired to test.
- Never pull a suspect image onto a production host to look
  at it. Inspect it somewhere disposable.
- Treat any secret found in a layer as exposed. Rotate it;
  deleting the layer later does not unshare the image.
- Do not fix findings by loosening other settings. Every
  exception gets a reason and an expiry date.
- A clean scan is a snapshot. New flaws are published daily,
  so rescanning on a schedule is part of the job.
