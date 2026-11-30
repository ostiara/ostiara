# Security policy

ostiara is an access-control tool, so a way around it is a security bug. Thank you for looking.

## Reporting a vulnerability
Please **don't open a public issue**. Report it privately through
[GitHub's private vulnerability reporting](https://github.com/ostiara/ostiara/security/advisories/new)
(the **Report a vulnerability** button on the repository's Security tab).

Helpful details:
- what you could do that you shouldn't, and as which identity;
- the ostiara version, Kubernetes version and distribution (kind, GKE, EKS, AKS, ...);
- the steps, commands or manifests to reproduce it.

You'll get a reply within a few days. Once it's fixed, a release and a GitHub security
advisory credit you, unless you'd rather stay anonymous.

## What counts
For example:
- getting a shell, an attach or a port-forward into a protected pod without an approval;
- approving your own request, or approving as someone else;
- the broker accepting a token it shouldn't, or trusting a forged identity;
- viewing recordings, or reading the audit log, without the RBAC to do it;
- changing or deleting audit lines or recordings without `ostiara audit verify` noticing;
- secrets leaking into chat notifications, logs or the `env` action.

Things ostiara documents as outside its reach, such as people who can edit workloads,
read Secrets or change the admission policy (see `ostiara doctor`), aren't bugs in themselves,
but tell us if the docs or `ostiara doctor` miss a way in.

## Supported versions
Only the latest release gets security fixes while ostiara is in 0.x.
