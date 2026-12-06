# Signatures: when to consider ML-DSA or SLH-DSA

Classical signatures (RSA, ECDSA, EdDSA) are not exposed to "harvest now,
decrypt later": a forgery needs a quantum computer when the attack happens.
So most signature work is planning, not urgent change. Facts checked on
2026-12-07.

## Contents
- The algorithms
- Standards for certificates, CMS and JOSE
- When to move first
- Platform support
- Practical cautions
- Sources

## The algorithms

| | ML-DSA (FIPS 204) | SLH-DSA (FIPS 205) |
|---|---|---|
| Basis | module lattices | hash functions only |
| Parameter sets | ML-DSA-44, ML-DSA-65, ML-DSA-87 | 12 sets: SHA2 or SHAKE, 128/192/256, small (s) or fast (f) |
| Public key | 1312, 1952, 2592 bytes | 32, 48 or 64 bytes |
| Signature | 2420, 3309, 4627 bytes | 7856 bytes (128s) up to 49856 bytes (256f) |
| Security category | 2, 3, 5 | 1, 3 or 5 |
| Good fit | general purpose signing, certificates, tokens | long-lived roots and firmware, where a conservative assumption matters more than size |

Both were published on 2024-08-13. FN-DSA (FIPS 206, based on Falcon) is still
in development and has not been published, not even as a draft.

## Standards for certificates, CMS and JOSE

| Use | Document |
|---|---|
| ML-DSA in X.509 certificates | RFC 9881 (October 2025) |
| SLH-DSA in X.509 | RFC 9909 (December 2025) |
| ML-KEM in X.509 | RFC 9935 (March 2026) |
| ML-DSA in CMS | RFC 9882 (October 2025) |
| SLH-DSA in CMS | RFC 9814 (July 2025) |
| ML-KEM in CMS | RFC 9936 (March 2026) |
| ML-DSA in JOSE and COSE | RFC 9964 (May 2026) |
| Composite ML-DSA (ML-DSA together with a classical signature) | RFC 10073 (November 2026) |
| ML-DSA in TLS 1.3 authentication | draft-ietf-tls-mldsa, not yet an RFC |

## When to move first

Consider ML-DSA or SLH-DSA early only for:
- trust anchors and long-lived CA keys you run yourself;
- firmware, boot and update signing for devices that stay in the field for
  many years;
- documents or logs whose signatures must stay verifiable for a decade or more.

For everything else (TLS server certificates from public CAs, session tokens,
short-lived JWTs), keep the classical signature, record it in the plan, and
make sure the code can switch algorithms later (crypto-agility.md).

## Platform support

| Platform | ML-DSA | SLH-DSA |
|---|---|---|
| OpenSSL | 3.5.0 | 3.5.0 |
| Go | `crypto/mldsa`, x509 and TLS 1.3 in 1.27 | not verified |
| Java | JDK 24 (JEP 497); JAR signing in JDK 26 | not in the JDK release notes we checked; Bouncy Castle 1.79 |
| .NET | `MLDsa` in .NET 10 | `SlhDsa` in .NET 10, experimental, not on Windows |
| Node.js | `node:crypto` 24.6.0, WebCrypto 24.7.0 | not verified |
| Python (pyca/cryptography) | 48.0.0 with OpenSSL 3.5 | not verified |
| rustls | ML-DSA certificates on by default from 0.23.44 (aws-lc-rs) | not verified |
| OpenSSH | `ssh-mldsa44-ed25519` host keys enabled in 10.6 | no |

## Practical cautions

- Signatures and keys are much larger than ECDSA or Ed25519. Check database
  columns, cookie and header limits, JWT size limits and certificate chain
  sizes before switching.
- Mixed fleets: verifiers must support the new algorithm before signers use it.
  Roll out verification first, then signing.
- Do not invent a composite format. If you need classical and ML-DSA together,
  use the composite ML-DSA RFC where your library supports it, or a protocol
  that carries two independent signatures.

## Sources

Checked on 2026-12-07.

- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (Table 2, sizes)
- FIPS 205: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf (Table 2, parameter sets)
- NIST IR 8547 (FN-DSA status, security categories): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- RFC index (RFC 9814, 9881, 9882, 9909, 9935, 9936, 9964, 10073): https://www.rfc-editor.org/rfc-index.xml
- RFC 10073: https://www.rfc-editor.org/info/rfc10073
- draft-ietf-tls-mldsa: https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes/
- Go 1.27: https://go.dev/doc/go1.27
- JEP 497: https://openjdk.org/jeps/497
- JDK 26 release notes: https://www.oracle.com/java/technologies/javase/26-relnote-issues.html
- Bouncy Castle Java: https://www.bouncycastle.org/download/bouncy-castle-java/
- .NET PQC: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
- Node.js crypto and WebCrypto: https://nodejs.org/api/crypto.html , https://nodejs.org/api/webcrypto.html
- pyca/cryptography changelog: https://cryptography.io/en/latest/changelog/
- rustls releases: https://github.com/rustls/rustls/releases
- OpenSSH release notes: https://www.openssh.com/releasenotes.html
