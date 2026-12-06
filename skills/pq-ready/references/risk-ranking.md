# Ranking the work

Rank findings by the harm they allow, not by how scary the algorithm name
looks. Facts checked on 2026-12-07.

## Contents
- Why key exchange comes first
- A simple score
- Order of work
- What the scanner cannot see
- US federal timelines
- Sources

## Why key exchange comes first

Data protected today by RSA key transport, ECDH, X25519 or finite field
Diffie-Hellman can be recorded now and decrypted once a large quantum computer
exists. NIST IR 8547 calls this the "harvest now, decrypt later" threat, gives
it as one of the main reasons the transition is urgent, especially for data
with long-term sensitivity, and notes that authentication can move on a
different schedule from key establishment. A forged signature needs a quantum
computer at the moment of the attack, so most signatures can move later. The
exceptions are signatures that must stay trusted for many years: root and
intermediate CA keys, firmware and boot signing keys, long-lived documents and
software update keys.

Symmetric crypto is not the problem. NIST IR 8547 says its symmetric standards
(hash functions, block ciphers such as AES, KDFs, AEADs, DRBGs) are
significantly less vulnerable to known quantum attacks and that NIST does not
expect to transition away from them as part of the PQC migration. The few
symmetric standards at the 112 bit level are disallowed in 2030.

## A simple score

For each finding, answer three questions:

| Question | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| How long must the data stay secret? | under 1 year | 1 to 5 years | 5 to 10 years | over 10 years |
| Where does it travel or rest? | one host or a private network you control | a provider network (cloud, CDN, managed DB) | the public internet | public internet and stored by third parties |
| Who controls both ends? | you, one deploy | you, several teams | you and partners | third parties |

Priority = lifetime x exposure. Break ties with effort, cheapest first:
version bump, then configuration, then code behind an existing interface,
then a stored data or protocol format change. The "who controls both ends"
answer tells you how long a change will take, not how urgent it is.

Examples:
- TLS from browsers to your API carrying account data kept for years: 3 x 3 = 9.
- RSA-OAEP wrapping data keys for backups kept seven years: 3 x 4 = 12.
- ECDSA signing short-lived session tokens: signature, plan only.
- 3DES in an internal tool: hygiene, schedule separately.

## Order of work

1. Version and configuration gates on internet-facing TLS (scanner tier high,
   `tls-config` and `runtime` categories). Often a single line each.
2. Key transport and key agreement in application code that protects stored
   or long-lived data (tier high, `key-transport` and `key-agreement`).
3. Internal TLS and service-to-service links (tier medium for upstream
   settings), SSH, mail.
4. Long-lived signatures: trust anchors, firmware, update signing.
5. Other signatures and key pairs (tier medium).
6. Legacy cipher hygiene (tier low).

Tier "info" items are inventory: post-quantum algorithms already present, and
versions that are fine.

## What the scanner cannot see

Ask the user about each of these and record the answer in the report:
- load balancers, CDNs, API gateways and ingress controllers (their TLS policy);
- managed databases, queues and caches and how clients connect to them;
- KMS, HSM and Vault keys (key specs, wrapping algorithms);
- VPNs (IPsec, WireGuard, OpenVPN) and SSH bastions;
- mail servers and providers, S/MIME or PGP use;
- mobile and desktop apps, certificate pinning, embedded devices and firmware;
- partner and third-party APIs, webhooks, SSO and identity providers (SAML,
  OIDC, JWT signing keys);
- backups and archives encrypted with public keys;
- code signing and release signing keys.

## US federal timelines

These apply to US federal agencies and, through contracts, to some suppliers.
They are useful context for anyone.

| Date | What | Source |
|---|---|---|
| 2030-01-02 | Agencies must support TLS 1.3 or a successor | EO 14306 (June 2025), repeated in OMB M-26-15 |
| 2030-12-31 | High value assets and high impact systems use PQC for key establishment | EO 14412 (June 2026) and OMB M-26-15 |
| 2030-12-31 | A FAR rule is to require contractors to comply with NIST FIPS that include PQC | EO 14412, section 6(c) |
| 2031-12-31 | High value assets and high impact systems use PQC for digital signatures | EO 14412 and OMB M-26-15 |
| after 2030 | NIST deprecates quantum-vulnerable RSA, ECDSA, EdDSA, DH and ECDH, at every key size | NIST IR 8547 (final, October 2026) |
| after 2035 | NIST disallows them | NIST IR 8547 |
| 2035 | Goal to mitigate as much quantum risk as feasible | NSM-10 (May 2022), OMB M-26-15 |

Notes:
- The final NIST IR 8547 does not treat 112 bit and 128 bit strengths
  differently: all quantum-vulnerable public-key algorithms are deprecated
  after 2030. Ranking RSA-2048 ahead of RSA-3072 on NIST grounds has no basis.
- NIST recommends ML-KEM-768 as the default ML-KEM parameter set.
- EO 14412 excludes national security systems, which follow NSA guidance.
  We could not retrieve the NSA CNSA 2.0 documents from their primary source,
  so their dates are not repeated here.

## Sources

Checked on 2026-12-07.

- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final): https://csrc.nist.gov/pubs/ir/8547/final and https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- Executive Order 14412, Securing the Nation Against Advanced Cryptographic Attacks: https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks
- OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography: https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf
- Executive Order 14306: https://www.federalregister.gov/documents/2025/06/11/2025-10804/sustaining-select-efforts-to-strengthen-the-nations-cybersecurity-and-amending-executive-order-13694
- NSM-10 (archived White House page): https://bidenwhitehouse.archives.gov/briefing-room/statements-releases/2022/05/04/national-security-memorandum-on-promoting-united-states-leadership-in-quantum-computing-while-mitigating-risks-to-vulnerable-cryptographic-systems/
