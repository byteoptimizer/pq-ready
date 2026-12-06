# Node.js, JavaScript and TypeScript

Facts checked on 2026-12-07.

## TLS

Official Node builds bundle OpenSSL, and only releases that bundle OpenSSL 3.5
or later offer X25519MLKEM768 by default:

| Line | First release with OpenSSL 3.5 |
|---|---|
| 22 | 22.20.0 |
| 24 | 24.5.0 |
| 25 | 25.0.0 |
| 26 | 26.0.0 |

Node 18, 20, 21 and 23 never bundled OpenSSL 3.5. Check a running process with
`node -p process.versions.openssl`. Builds that link an external OpenSSL
follow that library.

Settings that remove the hybrid:
- `ecdhCurve` other than `'auto'` (the default) replaces the group list. Drop it
  or list the hybrid first: `ecdhCurve: 'X25519MLKEM768:X25519:P-256'`.
- `maxVersion: 'TLSv1.2'`, `secureProtocol: 'TLSv1_2_method'` and the
  `--tls-max-v1.2` flag cap TLS at 1.2.

Defaults: `minVersion` is `'TLSv1.2'` and `maxVersion` is `'TLSv1.3'`.

## Application crypto

| Feature | Node |
|---|---|
| ML-DSA in `node:crypto` | 24.6.0 |
| ML-KEM and `crypto.encapsulate()` / `decapsulate()` | 24.7.0 |
| ML-KEM and ML-DSA in WebCrypto | 24.7.0 |
| Hybrid KEMs in WebCrypto (`'MLKEM768-X25519'`, `'MLKEM768-P256'`) | 26.10.0, marked as active development |

These need Node built with OpenSSL 3.5 or later. Node 22 has none of them. For
a hybrid KEM prefer the WebCrypto hybrids over combining ML-KEM and X25519
yourself, and pin the Node version because the API is still marked active
development.

JWT and JOSE libraries: `RS256`, `ES256` and similar are classical signatures
(plan, see signatures.md). JWE `RSA-OAEP` and `ECDH-ES` are classical key
transport and agreement (high).

## Sources

Checked on 2026-12-07.

- Node release index (bundled OpenSSL per release): https://nodejs.org/dist/index.json
- Node 22 changelog: https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V22.md
- Node 24 changelog: https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md
- `tls` module: https://nodejs.org/api/tls.html
- `crypto` module: https://nodejs.org/api/crypto.html
- WebCrypto: https://nodejs.org/api/webcrypto.html
