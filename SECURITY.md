# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in pq-ready.

Report it privately instead:

- Email support@byteoptimizer.com with "pq-ready security" in the subject, or
- Use **Report a vulnerability** on the repository's Security tab.

Tell us what you found, the commit you used, and the steps to reproduce it.
We will reply within five working days and keep you updated until it is fixed.
We are happy to credit you in the release notes if you would like.

## What counts

Security problems in the skill and its scripts, for example:

- `pq_scan.py` opening a file it says it never opens (private keys, `.env`
  files, keystores), writing inside the tree it scans, following a symlink,
  or using the network.
- A secret value getting past the redaction and showing up in a report
  (text, JSON, SARIF or CBOM).
- `pq_probe.py` contacting a host other than the one it was given (or the
  addresses that name resolves to), or a port other than the one given or the
  documented default for the check (443 for TLS, 25, 143 or 110 for STARTTLS,
  22 for SSH).
- Instructions in `SKILL.md` or the references that could lead an agent to
  weaken existing cryptography, contact hosts the user did not name, or read
  or print secrets.

A wrong or missing finding (a false positive or a missed issue) is a bug, not
a security problem. Please open a normal issue for it, with a link to your
source if it is about a version or a standard.

## Supported versions

Fixes go to the current `main` branch only.
