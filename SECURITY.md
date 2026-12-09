# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in pq-ready.

Report it privately instead:

- Use **Report a vulnerability** on the repository's Security tab, or
- Email support@byteoptimizer.com with "pq-ready security" in the subject.

Tell us what you found, the version or commit, and the steps to reproduce it.
We will reply within five working days and keep you updated until it is fixed.
We are happy to credit you in the release notes if you would like.

## What counts

Security problems in the skill and its scripts, for example:

- `pq_scan.py` reading a file it says it never opens (private keys, `.env`
  files, keystores), or sending anything over the network.
- `pq_probe.py` contacting a host or port it was not given.
- Instructions in `SKILL.md` or the references that could lead an agent to
  weaken existing cryptography.

A wrong or missing finding (a false positive or a missed issue) is a bug, not
a security problem. Please open a normal issue for it, with a link to your
source if it is about a version or a standard.

## Supported versions

Only the latest release on the `main` branch gets fixes.
