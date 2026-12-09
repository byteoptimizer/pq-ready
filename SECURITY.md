# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in pq-ready.

Report it privately instead:

- Email support@byteoptimizer.com with "pq-ready security" in the subject, or
- Use **Report a vulnerability** on the repository's Security tab, if it is
  shown there.

Tell us what you found, the version you used (the `version` in
`.claude-plugin/plugin.json`, a tag, or the commit if you cloned the
repository), and the steps to reproduce it. We will reply within five working
days and keep you updated until it is fixed. We are happy to credit you in the
fix commit and the changelog if you would like.

## What counts

Security problems in the skill and its scripts, for example:

- `pq_scan.py` opening a file it says it never opens (private keys,
  certificates, keystores, `.env` files and other secret stores), following a
  symlink inside the tree it scans, using the network, or writing inside the
  scanned tree anything other than the `--output` or `--write-baseline` file
  you named.
- A secret value getting past the redaction and showing up in a report
  (text, JSON, SARIF or CBOM).
- `pq_probe.py` contacting a host other than the one it was given (or the
  addresses that name resolves to), or a port other than the one given or the
  documented default for the check (443 for TLS, 25, 143 or 110 for STARTTLS,
  22 for SSH).
- Instructions in `SKILL.md` or the references that could lead an agent to
  weaken existing cryptography, contact hosts the user did not name, or read
  or print secrets.

Not a security problem: the scanner reading what a path you passed points to,
even when that path is itself a symlink. A wrong or missing finding (a false
positive or a missed issue) is a bug too, not a security problem. Please open
a normal issue for it, with a link to your source if it is about a version or
a standard.

## Supported versions

Fixes go to the current `main` branch. If you pinned a release tag, move to
the newest tag or to `main` to get them.
