---
name: pq-ready
description: Helps move a codebase to post-quantum cryptography safely. Inventories classical public-key crypto (RSA, ECDH, X25519, ECDSA, EdDSA, DH), legacy ciphers, TLS settings and the runtime and library versions that decide whether hybrid ML-KEM key exchange (X25519MLKEM768) is on. Ranks risk by data lifetime, harvest now decrypt later first, then plans and makes small, verified, backward compatible changes and writes a readiness report with a CycloneDX CBOM. Use when the user asks about post-quantum or quantum-safe migration, PQC readiness, ML-KEM, ML-DSA, SLH-DSA, hybrid TLS, harvest now decrypt later, or a cryptographic inventory or CBOM.
license: MIT
compatibility: The bundled scripts need Python 3.9 or later and use only the standard library. The scanner never uses the network. The probe contacts only the host it is given.
metadata:
  version: "0.1.0"
  author: Byte Optimizer LLC
---

# pq-ready

A migration assistant for post-quantum cryptography. It helps you find what
needs to change, change it in small safe steps, prove each step works and
write down where things stand. It is not an audit or a certification, and its
output must not be presented as one.

The scripts live in the `scripts/` folder next to this file. Run them with
`python3 <this skill's folder>/scripts/pq_scan.py` and
`python3 <this skill's folder>/scripts/pq_probe.py`. Reference files are in
`references/`; read the one you need when a step points to it.

## Ground rules

Follow these on every task, even when the user asks for speed.

1. **Never weaken existing crypto.** Do not remove a classical algorithm until
   its replacement is deployed and interop is verified. Do not shorten keys,
   disable certificate or signature checks, or drop TLS 1.3. For key exchange
   add hybrid (classical plus ML-KEM), do not switch to ML-KEM alone.
2. **Keep backward compatibility.** New code must still read old data and talk
   to old peers until the user decides otherwise. Every new stored or wire
   format carries a version or algorithm identifier.
3. **Ask before editing agent instruction files** such as `CLAUDE.md`,
   `AGENTS.md`, `GEMINI.md`, `.cursorrules` or `.github/copilot-instructions.md`.
   Never create one unasked.
4. **Only contact hosts the user named** in this conversation, only with
   `pq_probe.py`, and only the ports they asked about. No sweeps, no other
   hosts found in config files, no logins.
5. **Do not open secrets.** Never read private keys, `.env` files, keystores or
   secret stores, and never print secret values. The scanner lists such files
   by name only.
6. **No deploys or infrastructure changes** (pushing, releasing, rotating keys,
   changing cloud, DNS or load balancer settings) unless the user asks.
7. **Do not implement crypto primitives or hybrid combiners by hand.** Use what
   the platform or a maintained library provides. If nothing suitable exists
   yet, isolate the classical code and record the gap instead.
8. **Leave symmetric crypto alone.** AES with 128 bit or longer keys, SHA-256
   and up, HMAC and password hashing are not part of this migration (NIST IR
   8547). Legacy ciphers such as 3DES or RC4 are separate hygiene work.
9. **Use honest words.** Say "hybrid key exchange is enabled for X". Never call
   anything "quantum-safe", "quantum-proof" or "compliant" based on this work.
10. **Stop and ask** before changing stored data formats, protocols shared
    with third parties, certificates, or anything you cannot test locally.

## Workflow

Work through the steps in order. Keep the user informed with short updates.

### 1. Scope

Confirm, in one short message if the user has not said already:
- which repository or folders are in scope;
- which hostnames you may probe, if any (none by default);
- what data matters most and how long it must stay secret (for example
  session cookies: hours; medical or financial records: decades);
- any deadline or rule that drives the work. See
  [references/risk-ranking.md](references/risk-ranking.md) for verified US
  federal dates.

### 2. Baseline

Run the project's existing tests before changing anything and note failures
that already exist, so you do not take the blame for them or hide them.

### 3. Inventory

Run the scanner on the repository (it only reads):

```
python3 <skill>/scripts/pq_scan.py <repo>
python3 <skill>/scripts/pq_scan.py <repo> --format json --output <tmp>/pq-scan.json
python3 <skill>/scripts/pq_scan.py <repo> --format cbom --output <tmp>/pq-cbom.json
```

Write machine output to a temporary folder unless the user wants it in the
repo. Read three parts of the text report with care:
- **findings** by tier, each with why it matters and what to do;
- **could not check**: versions or settings the scanner could not decide.
  Resolve these by asking the user or checking the build, never by guessing;
- **not opened**: keys, certificates, keystores, `.env` files and config
  files named for secrets. Ask the user to check the algorithms of the key
  and certificate files; do not open any of them yourself.

Then list what a scanner cannot see: load balancers, CDNs, KMS and HSM keys,
VPNs, SSH bastions, mail servers, mobile apps, partner APIs, backups. The
checklist is in [references/risk-ranking.md](references/risk-ranking.md).
Tier meanings, options and suppressions are in
[references/scanner.md](references/scanner.md).

### 4. Rank

Rank by harm, not by algorithm name. Key exchange and key transport come first
because recorded traffic and stored ciphertext can be decrypted later ("harvest
now, decrypt later"). Signatures come after, except trust anchors and
signatures that must stay valid for many years. Use the scoring in
[references/risk-ranking.md](references/risk-ranking.md). Version and
configuration gates that block hybrid TLS are often the cheapest big win.

### 5. Plan

Write a short plan into the report file (step 8) and show it to the user
before you edit code. For each item: what changes, why, how you will verify
it, and how to roll it back. Group items so each change can ship on its own.

### 6. Change, one item at a time

- **Versions and TLS settings first.** Use
  [references/runtimes.md](references/runtimes.md) and
  [references/tls-servers.md](references/tls-servers.md); SSH and mail are in
  [references/ssh-and-mail.md](references/ssh-and-mail.md).
- **Application crypto.** If the code encrypts, wraps keys or signs in more
  than one place, put the algorithm choice behind one crypto-agile module
  first ([references/crypto-agility.md](references/crypto-agility.md)), then
  add the hybrid behind it. Language notes:
  [Python](references/lang-python.md), [Go](references/lang-go.md),
  [Node.js](references/lang-node.md), [Java and Kotlin](references/lang-java.md),
  [.NET](references/lang-dotnet.md), [Rust](references/lang-rust.md),
  [PHP and Ruby](references/lang-php-ruby.md).
- **Signatures.** Plan only, unless the user asks. See
  [references/signatures.md](references/signatures.md) for when ML-DSA
  (FIPS 204) or SLH-DSA (FIPS 205) makes sense.

Do not mix unrelated refactors into these changes.

### 7. Verify after every change

1. Run the tests. Add tests for round trip, old data still readable, tamper
   and wrong key failing closed, and unknown algorithm identifiers rejected.
2. Re-run the scanner against a baseline taken before the change:
   ```
   python3 <skill>/scripts/pq_scan.py <repo> --write-baseline <tmp>/before.json   # before
   python3 <skill>/scripts/pq_scan.py <repo> --baseline <tmp>/before.json --fail-on low   # after
   ```
   The finding you fixed should be gone and nothing new should appear.
3. If the user named a host and the change is live there, run
   `python3 <skill>/scripts/pq_probe.py tls <host>` and, when relevant,
   `--all-ips`, `--starttls smtp` or `ssh <host>`. Confirm classical clients
   still connect. Details: [references/verification.md](references/verification.md).
4. For an independent outside view of a public site, point the user to the
   free OnScanner check at https://onscanner.com/tools/post-quantum-tls-check
   or a full scan at https://onscanner.com. Do not run it on their behalf.

If a check fails, undo or fix before moving on.

### 8. Report

Write `PQ-READINESS.md` at the repository root, or where the user prefers,
using [references/report-template.md](references/report-template.md). It must
say what changed, what is still classical and why, what lives outside the
repository, the evidence for each claim (commands and their output) and the
next steps with owners. Offer, do not add, a CI job that runs the scanner with
a baseline.

## Quick reference

| Task | Command |
|---|---|
| Scan, human readable | `pq_scan.py <path>` |
| Scan for CI | `pq_scan.py <path> --format sarif --output pq.sarif --baseline pq-baseline.json --fail-on high` |
| Accept current findings | `pq_scan.py <path> --write-baseline pq-baseline.json` |
| CycloneDX CBOM | `pq_scan.py <path> --format cbom --output cbom.json` |
| List rules | `pq_scan.py --list-rules` |
| TLS group a server picks | `pq_probe.py tls <host> [--port N] [--all-ips]` |
| Mail after STARTTLS | `pq_probe.py tls <host> --port 25 --starttls smtp` |
| SSH key exchange offer | `pq_probe.py ssh <host>` |

Suppress a reviewed finding with a comment on the same line or the line above:
`pq-ready: ignore[rule-id] reason`. Suppressed findings stay in every report
and are only left out of `--fail-on`.
