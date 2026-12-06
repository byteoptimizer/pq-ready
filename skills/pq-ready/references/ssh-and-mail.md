# SSH and mail

Recorded SSH sessions and mail in transit are classic "harvest now, decrypt
later" targets. Facts checked on 2026-12-07.

## OpenSSH

| Version | Post-quantum key exchange |
|---|---|
| 9.0 (2022-04-08) | `sntrup761x25519-sha512@openssh.com` becomes the default |
| 9.9 (2024-09-19) | adds `mlkem768x25519-sha256` and the unsuffixed name `sntrup761x25519-sha512` |
| 10.0 (2025-04-09) | `mlkem768x25519-sha256` becomes the default |
| 10.1 (2025-10-06) | the client warns when a non post-quantum key exchange is negotiated (`WarnWeakCrypto`) |
| 10.6 (2026-10-06) | enables the hybrid `ssh-mldsa44-ed25519` signature algorithm; `WarnWeakCrypto` also in `sshd_config` |

So a current OpenSSH on both ends already uses a post-quantum hybrid. The usual
problems are an old server or client, or a `KexAlgorithms` override.

`KexAlgorithms` syntax (`sshd_config` and `ssh_config`):
- a plain list replaces the defaults;
- `+list` appends to the defaults;
- `-list` removes from the defaults;
- `^list` puts the list at the head of the defaults.

A safe override keeps the defaults and only raises the hybrid:

```
KexAlgorithms ^mlkem768x25519-sha256
```

Note the unsuffixed `sntrup761x25519-sha512` name exists only from OpenSSH 9.9;
older versions know only the `@openssh.com` spelling.

The scanner flags plain lists without a post-quantum algorithm and `-` lists
that remove one. To see what a server offers, without logging in:

```
python3 <skill>/scripts/pq_probe.py ssh <host>
```

It reads the server's key exchange offer, which the server sends before any
authentication, and closes the connection. The version banner is shown for
information only: distributions backport fixes and banners can be changed, so
the verdict uses the offer itself.

## Postfix

Postfix 3.10 and later, compiled with OpenSSL 3.0 or later, accept KEM names
such as X25519MLKEM768 in `tls_eecdh_auto_curves`. With OpenSSL 3.5 or later the
Postfix default includes X25519MLKEM768 and only sends that key share when the
server asks for it. Setting both `tls_eecdh_auto_curves` and
`tls_ffdhe_auto_groups` to empty hands the choice to the OpenSSL configuration
(Postfix 3.6.17, 3.7.13, 3.8.8, 3.9.2 and later). The scanner flags an
explicit `tls_eecdh_auto_curves` list without an ML-KEM group.

## Dovecot

`ssl_curve_list` is a colon separated list in preference order; empty means the
TLS library defaults. It applies to incoming and outgoing connections. The
scanner flags a list without an ML-KEM group.

## Checking mail servers

```
python3 <skill>/scripts/pq_probe.py tls mail.example.com --port 25 --starttls smtp
python3 <skill>/scripts/pq_probe.py tls mail.example.com --port 587 --starttls smtp
python3 <skill>/scripts/pq_probe.py tls imap.example.com --port 143 --starttls imap
python3 <skill>/scripts/pq_probe.py tls imap.example.com --port 993
```

Only probe mail hosts the user names. Many networks block outbound port 25, and
MX hosts are often run by a provider, so a failure can be the network or a
third party rather than the user's own server.

## Sources

Checked on 2026-12-07.

- OpenSSH release notes: https://www.openssh.com/releasenotes.html
- OpenSSH post-quantum page: https://www.openssh.com/pq.html
- `sshd_config` manual: https://man.openbsd.org/sshd_config
- Postfix parameters (`tls_eecdh_auto_curves`, `tls_ffdhe_auto_groups`): https://www.postfix.org/postconf.5.html
- Dovecot settings (`ssl_curve_list`): https://doc.dovecot.org/latest/core/summaries/settings.html
