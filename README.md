# pq-ready

pq-ready is an agent skill that helps an AI coding agent move a codebase to
post-quantum cryptography without breaking it. It works with Claude Code and
with other agents that support the Agent Skills format.

It gives the agent a workflow (inventory, risk ranking, a plan, small changes,
verification after each change, a final report), a read-only scanner, a small
live checker for hosts you name, and reference notes with minimum versions and
sources.

pq-ready is a migration assistant. It is not an audit, a certification or a
compliance check, and it does not make anything "quantum-safe" by itself.

## What it does

- **Finds classical public-key crypto** in Python, Go, Rust, JavaScript and
  TypeScript, Java, Kotlin, C#, PHP and Ruby: RSA encryption and signatures,
  ECDH, X25519, ECDSA, EdDSA, finite field Diffie-Hellman, JWT and JOSE
  algorithms, plus legacy ciphers such as 3DES, RC4 and ECB mode.
- **Finds TLS settings that block hybrid key exchange** in nginx, Apache,
  Caddy, HAProxy, OpenSSH, Postfix, Dovecot, Traefik, Envoy, ingress-nginx and
  AWS load balancer policies, and in application code (TLS capped at 1.2, group
  lists without X25519MLKEM768).
- **Checks the versions that decide it**: the `go` line in go.mod, the OpenSSL
  in your Docker base image, Node.js and JDK versions, rustls and its crypto
  provider in Cargo.lock, and more. Often the version alone decides whether
  X25519MLKEM768 is on.
- **Keeps noise down**: comments are ignored, rules match specific calls and
  imports, cipher strings are read with their exclusions, and anything it
  cannot decide is listed as "could not check" instead of guessed.
- **Fits into CI**: a baseline file so only new findings fail the build, inline
  suppressions that stay visible in every report, and output as text, JSON,
  SARIF 2.1.0 and a CycloneDX 1.6 CBOM.
- **Checks a live host you name**: which TLS group a browser-like client gets,
  whether a hybrid-only client is accepted, whether older clients still
  connect, the same after SMTP, IMAP or POP3 STARTTLS, and which key exchange
  an SSH server offers.
- **Guides the agent** to rank work by how long data must stay secret
  ("harvest now, decrypt later" first), keep backward compatibility, never
  weaken existing crypto, ask before touching agent instruction files, and
  contact only hosts you name.

## What it does not do

- It does not prove the absence of classical crypto. It reads source and
  configuration; it does not follow data flow, read binaries or inspect
  running systems beyond the TLS and SSH handshakes you ask for.
- It does not open private keys, certificates, keystores or `.env` files. It
  lists them by name so you can check them.
- It does not change cloud, DNS, load balancer or key management settings,
  deploy, or push. The agent may suggest such changes; you make them.
- It does not test QUIC or HTTP/3.
- It does not make compliance claims.

## Install

### Claude Code plugin

In a Claude Code session:

```
/plugin marketplace add byteoptimizer/pq-ready
/plugin install pq-ready@byteoptimizer
```

To pin a release, add `#<tag>` to the repository, for example
`/plugin marketplace add byteoptimizer/pq-ready#v0.1.0`.

The plugin contains one skill and nothing else: no hooks, no MCP servers, no
commands that run on install. The skill's scripts run only when the agent
calls them, under your normal permission prompts.

### Copy the skill

Copy `skills/pq-ready` into your personal or project skills folder:

```
git clone https://github.com/byteoptimizer/pq-ready
cp -r pq-ready/skills/pq-ready ~/.claude/skills/pq-ready          # every project
cp -r pq-ready/skills/pq-ready <project>/.claude/skills/pq-ready  # one project
```

Other agents that support Agent Skills can load the same folder; see your
agent's documentation for where skills go.

## Use

Ask your agent in plain words, for example:

- "Check this repo for post-quantum readiness and write a plan."
- "Turn on hybrid ML-KEM key exchange for our nginx and Go services."
- "Make a CBOM of the crypto in this project."
- "Is api.example.com using X25519MLKEM768?" (the agent will only check hosts
  you name)

The agent writes its findings and evidence to `PQ-READINESS.md` unless you ask
for another place.

You can also run the tools yourself. They need Python 3.9 or later and nothing
else.

```
python3 skills/pq-ready/scripts/pq_scan.py path/to/repo
python3 skills/pq-ready/scripts/pq_scan.py path/to/repo --format cbom --output cbom.json
python3 skills/pq-ready/scripts/pq_scan.py path/to/repo --write-baseline pq-baseline.json
python3 skills/pq-ready/scripts/pq_scan.py path/to/repo --baseline pq-baseline.json --fail-on high --format sarif --output pq.sarif

python3 skills/pq-ready/scripts/pq_probe.py tls example.com
python3 skills/pq-ready/scripts/pq_probe.py tls mail.example.com --port 587 --starttls smtp
python3 skills/pq-ready/scripts/pq_probe.py ssh git.example.com
```

To suppress a finding you have reviewed, add a comment on the same line or the
line above: `pq-ready: ignore[rule-id] reason`. Suppressed findings still show
up in every report.

For an outside view of a public website, try the free OnScanner check at
https://onscanner.com/tools/post-quantum-tls-check or a full scan at
https://onscanner.com.

## How we keep the facts honest

Every version number and standard in `skills/pq-ready/references` was checked
against a primary source (NIST, IETF, IANA, vendor documentation and release
notes) and carries a link and a "checked on" date. Where we could not confirm
something, the notes say so instead of guessing. If you find a mistake, please
open an issue with a link to the source.

## Tests

```
python3 -m unittest discover -s tests -t tests
```

The tests run offline. Each fixture file marks the findings it must produce,
and every unmarked line is a near miss that must stay silent, so both false
positives and false negatives fail the suite. Other tests cover version
handling, baselines, suppressions, SARIF and CycloneDX structure, and the
TLS, STARTTLS and SSH checks against local test servers.

## License

MIT. Copyright (c) 2026 Byte Optimizer LLC. See [LICENSE](LICENSE).

Built by Byte Optimizer (https://byteoptimizer.com), makers of OnScanner
(https://onscanner.com).
