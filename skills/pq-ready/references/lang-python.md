# Python

Facts checked on 2026-12-07.

## TLS (the `ssl` module)

- `ssl` uses the OpenSSL it was built against. With OpenSSL 3.5 or later and
  default settings, clients offer X25519MLKEM768 and servers prefer it. Check
  with `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`.
- python.org installers for Windows and macOS ship OpenSSL 3.5 from Python
  3.13.16, 3.14.6 and 3.15.0. On Linux, Python normally uses the
  distribution's OpenSSL (see runtimes.md for versions).
- `SSLContext.set_ecdh_curve(name)` sets one curve and applies to server
  sockets only. With OpenSSL 3 it replaces the group list with that single
  group, which removes the hybrid. Remove the call or, on Python 3.15, use
  `SSLContext.set_groups("X25519MLKEM768:X25519:secp256r1")`.
- Python 3.15 adds `set_groups()`, `get_groups()` (needs OpenSSL 3.5) and
  `SSLSocket.group()`, which reports the negotiated group: useful in tests.
- `maximum_version = ssl.TLSVersion.TLSv1_2`, `ssl.OP_NO_TLSv1_3` and the
  `PROTOCOL_TLSv1_2` style constants rule out TLS 1.3 and so the hybrid.

## Application crypto with pyca/cryptography

- 47.0.0 added ML-KEM and ML-DSA for builds on AWS-LC or BoringSSL only.
- 48.0.0 added them for OpenSSL 3.5 or later, so the standard wheels have
  them. The latest release is 51.0.1 (2026-12-03).
- We found no hybrid KEM API in pyca/cryptography. Do not build one by
  combining ML-KEM and X25519 secrets yourself. Keep the classical scheme,
  move it behind the crypto-agile module (crypto-agility.md) and record the
  gap, or use a maintained library that provides a hybrid.

Typical findings and what to do:

| Finding | Meaning | Action |
|---|---|---|
| `py.rsa-oaep`, `py.pycryptodome-rsa-encrypt` | RSA wraps a key or data | high: move behind the agility module, plan a hybrid KEM |
| `py.ecdh`, `py.x25519`, `py.dh` | classical key agreement | high, same as above |
| `py.ecdsa`, `py.rsa-pss`, `py.eddsa`, `py.dsa` | signatures | plan; see signatures.md |
| `py.rsa-keygen`, `py.ec-keygen` | key pair with no visible use | find the callers first |
| `py.tls-max12`, `py.tls-groups-pin` | TLS settings that block the hybrid | change the setting |

PyCryptodome has a `PKCS1_v1_5` module under both `Crypto.Cipher`
(encryption) and `Crypto.Signature` (signing); the scanner uses the import to
tell them apart.

## Sources

Checked on 2026-12-07.

- Python `ssl` (3.15): https://docs.python.org/3.15/library/ssl.html
- What's new in Python 3.15: https://docs.python.org/3.15/whatsnew/3.15.html
- Python changelogs (installer OpenSSL): https://docs.python.org/3.13/whatsnew/changelog.html , https://docs.python.org/3.14/whatsnew/changelog.html , https://docs.python.org/3.15/whatsnew/changelog.html
- CPython `set_ecdh_curve` source: https://github.com/python/cpython/blob/main/Modules/_ssl.c
- OpenSSL default groups: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
- pyca/cryptography changelog: https://cryptography.io/en/latest/changelog/
