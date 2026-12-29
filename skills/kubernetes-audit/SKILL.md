---
name: kubernetes-audit
description: Audit a Kubernetes cluster you own: who can do what, what is exposed, and where a small breach becomes a big one.
---

# Kubernetes Audit

## When to use

Use this when you inherit a cluster, before a customer review,
or on a regular pass. Clusters grow by copy-paste, and old
permissions and forgotten services pile up quietly.

Only audit clusters you own or where the owner gave written
permission.

## Inputs

- Cluster name, provider, and Kubernetes version
- Read-only access where possible
- Namespace list and which ones hold production data
- Who should have access: people, teams, and automation

## Workflow

1. Check the version. An end-of-life control plane misses
   security fixes. Note the upgrade path if it is behind.
2. List cluster-level role bindings. Cluster admin rights
   should belong to a named few humans and almost no
   automation. Every extra holder needs a reason.
3. Review service accounts. Look for accounts with broad
   rights, tokens that never expire, and the default account
   being used by real workloads.
4. Check pod security settings. Workloads should not run
   privileged, share the host network, or mount host folders.
   Flag every exception and ask who approved it.
5. Review network policies. By default pods can talk to
   everything. Production namespaces should only reach
   what they need, and the metadata service of the cloud
   should be blocked from pods that do not need it.
6. List exposed services. Load balancers and ingress rules
   facing the internet should match a known list. Anything
   unknown, above all dashboards and admin panels, is a
   finding until proven planned.
7. Check secrets handling. Secrets should be encrypted at
   rest, scoped to a namespace, and readable only by the
   workloads that need them. Plain secrets in source control
   are exposed secrets.
8. Review image sources. Workloads should pull from your
   registry with pinned tags or digests. Random public images
   with floating tags are a supply risk.
9. Look at resource limits and quotas per namespace, so one
   compromised or runaway workload cannot starve the cluster.
10. Check audit logging. API server logs should exist, leave
    the cluster, and be kept long enough to investigate.
    Without them, you cannot answer who did what.
11. Hunt for leftovers: test namespaces, old jobs, unused
    persistent volumes, and accounts for people who left.
12. Group findings by blast radius. Identity and exposure
    first, tidy-up last.

## Output format

- Cluster name, version, date, and who ran the audit
- Summary in five lines or less, biggest risks first
- Findings table: title, severity, namespace or resource
- For each finding: what you saw, why it matters, suggested fix
- List of areas checked and found fine
- Items you could not check and what access you would need

## Guardrails

- Read first, change nothing during the audit unless the
  owner asks. Deleting a binding can stop production.
- Never download secret values to prove a point. Names and
  permissions are enough evidence.
- Do not create new admin accounts or tokens for convenience.
- If you find signs of active misuse, stop tidying, preserve
  logs, and tell the owner at once.
- Treat any token you find in a repo or ticket as exposed
  and tell the owner to rotate it.
