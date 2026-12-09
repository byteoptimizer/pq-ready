# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in pq-ready.

Report it privately instead:

- Email support@byteoptimizer.com with "pq-ready security" in the subject, or
- Use **Report a vulnerability** on the repository's Security tab, if it is
  shown there.

Tell us what you found, the commit you used (`git rev-parse HEAD`, or the
commit your plugin install points to), and the steps to reproduce it. We will
reply within five working days and keep you updated until it is fixed. We are
happy to credit you in the fix commit if you would like.

## What counts

Security problems in the skill and its scripts, for example:

- `pq_scan.py` opening a file it says it never opens (the list is under
  "Never opens" in `skills/pq-ready/references/scanner.md`: `.env` files,
  private keys, certificates, keystores, SSH keys and config files named for
  secrets), following a symlink inside the tree it scans, using the network,
  or writing inside the scanned tree anything other than the `--output` or
  `--write-baseline` file you named.
- A report made without `--snippets` showing source code other than the
  setting a finding is about, or showing a
  secret of a kind the "always hidden" list in `scanner.md` covers (URL
  credentials, a value after `password=` or `token:` and similar, an
  `Authorization` header value, a private key block). Secrets that get
  through in a `--snippets` line, or in a best-effort shape, are a normal
  bug: open a normal issue, without the secret.
- `pq_probe.py` contacting a host other than the one it was given (or the
  addresses that name resolves to), or a port other than the one given or the
  documented default for the check (443 for TLS, 25, 143 or 110 for STARTTLS,
  22 for SSH).
- Instructions in `SKILL.md` or the references that could lead an agent to
  weaken existing cryptography, contact hosts the user did not name, or read
  or print secrets.

Not a security problem, so please open a normal issue instead:

- The scanner following a directory you passed as the path, even when that
  directory is itself a symlink. A file path that is a symlink is skipped.
- A secret file whose name is not on the "Never opens" list. Tell us the name
  and we will add it.
- A wrong or missing finding (a false positive or a missed issue). Add a link
  to your source if it is about a version or a standard.

## Supported versions

Fixes go to the current `main` branch. If you pinned a tag or a commit, move
to `main` to get them.
