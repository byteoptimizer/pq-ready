# The scanner

`scripts/pq_scan.py` reads a directory tree and reports classical public-key
crypto, legacy ciphers, TLS settings that block hybrid key exchange, and the
versions that decide whether hybrid key exchange is on. It uses only the
Python standard library, makes no network connections and never writes inside
the scanned tree.

## Contents
- Options
- Tiers
- How it keeps noise down
- Suppressions
- Baselines and CI
- Output formats
- What it reads and skips
- Rules

## Options

```
pq_scan.py [PATH] [--format text|json|sarif|cbom] [--output FILE]
           [--baseline FILE] [--write-baseline FILE]
           [--fail-on high|medium|low|never] [--exclude GLOB ...]
           [--include-vendored] [--snippets] [--show-info] [--list-rules]
```

Exit codes: 0 done, 1 a new unsuppressed finding at or above `--fail-on`, 2
usage error.

## Tiers

| Tier | Meaning |
|---|---|
| high | Harvest now, decrypt later exposure (classical key transport or key agreement), or a setting or version that blocks hybrid key exchange. |
| medium | Classical signatures, key pairs whose use is not visible in the same file, settings for upstream or internal links, and version gates with a caveat (library modules, JDK before 27). |
| low | Legacy ciphers and other hygiene. Findings in test code are capped at low. |
| info | Inventory: post-quantum algorithms already referenced. Versions and libraries are listed under "inventory". |

Every finding carries a one-line reason and a fix, plus a pointer to the
reference file with details.

## How it keeps noise down

- Comments and docstrings are removed before matching, with a small lexer per
  language, so prose never matches. Calls inside string literals do not match
  either; algorithm names in strings do.
- Rules key on specific API calls, constants and exact string literals, mostly
  only when the file imports the library in question (for Go, the import path
  and its alias).
- Cipher strings are negation aware: `!RC4` and `-3DES` are exclusions.
  Static RSA suites are reported only when named explicitly, because OpenSSL's
  own DEFAULT, HIGH and ALL lists include them.
- Multi-line group lists are read as a whole, so a list that includes
  X25519MLKEM768 on a later line is not flagged.
- A key generation finding is dropped when the same file shows how that key
  family is used, so one RSA-OAEP flow gives one finding, not two.
- In Rust, a match on a `use` line is reported only when the file has no
  matching use site for that rule, and items under a `cfg` attribute that
  requires `test` (for example `#[cfg(test)] mod tests { }`) count as test
  code.
- A rustls version or crypto provider read from Cargo.lock only becomes a
  finding when a Cargo.toml in the same workspace mentions rustls outside dev
  and build dependencies (a dependency, a feature, a workspace dependency) or
  depends on a crate that always uses rustls. Lockfiles also list test-only
  crates, so otherwise it is a "could not check" item.
- Versions that cannot be decided (floating Docker tags, version ranges,
  releases outside the verified tables) go to "could not check" instead of
  becoming findings or disappearing.

## Suppressions

Put a comment on the same line, or alone on the line above:

```
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # pq-ready: ignore[py.rsa-keygen] signing only, tracked in PQ-READINESS.md
```

Use `ignore[*]` for every rule on that line. Suppressed findings still appear
in every output (text: "SUPPRESSED IN SOURCE"; SARIF: `suppressions` with kind
`inSource`; JSON: `suppressed` holds the reason). They only stop counting for
`--fail-on`. A comment that says `pq-ready: ignore` without a rule in brackets
is not applied and is listed under "could not check".

## Baselines and CI

```
pq_scan.py . --write-baseline pq-baseline.json      # accept today's findings
pq_scan.py . --baseline pq-baseline.json --fail-on high --format sarif --output pq.sarif
```

Fingerprints use the rule, the file and the normalized line content (not the
line number), so moving code around does not create "new" findings. The line
content is taken after snippet redaction (with or without `--snippets`), and
only a short hash of it is stored, so a scanner update that hides more can
change some fingerprints: write the baseline again after updating. A JSON
report also works as a baseline. SARIF results carry `baselineState`.

Example GitHub Actions step (no third-party actions needed to run it):

```yaml
- name: Post-quantum readiness scan
  run: python3 path/to/pq-ready/skills/pq-ready/scripts/pq_scan.py . --baseline pq-baseline.json --fail-on high
```

## Output formats

- **text**: grouped by tier and rule, with reasons, fixes, snippets (only with
  `--snippets`), suppressed items, "could not check", inventory and files not
  opened.
- **json**: everything, including facts, skipped files and fingerprints.
- **sarif**: SARIF 2.1.0 for code scanning tools. Info findings are left out.
  Levels: high is `error`, medium `warning`, low `note`.
- **cbom**: CycloneDX 1.6 with `cryptographic-asset` components (algorithms
  and protocols, with occurrences) and the detected runtimes, images and TLS
  libraries.

## What it reads and skips

Reads: Python, Go, Rust, JavaScript and TypeScript (also `.svelte`, `.vue`),
Java, Kotlin, C#, PHP, Ruby; nginx, Apache, Caddy, HAProxy, OpenSSH, Postfix
and Dovecot configs (including `.template`, `.j2` and similar); Dockerfiles;
go.mod, package.json, `.nvmrc`, `.node-version`, `.tool-versions`, Cargo.lock
and Cargo.toml, container images in Compose and stack files (a top-level
`services:` key) and Kubernetes manifests (CI pipeline files are left out
because their images only build),
Python requirements and lock files, Gemfile.lock, composer files, pom.xml,
Gradle files, .NET project files; YAML, TOML, properties, shell and Terraform
files for a few settings (GODEBUG, JDK TLS properties, Traefik, Envoy,
ingress-nginx, AWS ELB policies).

Skips: `node_modules`, `vendor`, build output, virtual environments and
similar (unless `--include-vendored`), symlinks, binary and minified files,
files over 2 MB (30 MB for lockfiles).

Never opens:

- `.env` files (templates such as `.env.example` are read);
- private keys, certificates and keystores (`.pem`, `.key`, `.crt`, `.p12`,
  `.jks` and similar), SSH keys (`id_rsa` and so on);
- `credentials`, `.netrc`, `.pgpass`, `.htpasswd`;
- config files named for secrets: `secrets` or `credentials` (optionally
  with a leading dot and an environment such as `.prod`, `-dev` or `.local`)
  ending in `.yaml`, `.yml`, `.toml`, `.json`, `.ini`, `.properties`, `.conf`
  or `.cfg`, such as `secrets.toml` or `.secrets.prod.yaml`, plus
  `database.yml` and `vault.yml`. Names that only contain the word, such as
  `sealed-secrets-controller.yaml` or `secrets.example.yaml`, are read.

They are listed under "not opened" so a person can check them. A file that is
not a regular file (a FIFO or a device, for example) is skipped. A file or
directory swapped for a symlink during the scan is not followed: the file is
opened with `O_NOFOLLOW` where the system has it, and skipped if its real path
is outside the scanned tree.

Reports carry no full source lines by default: each finding has a file, a
line, a rule and a fix, and the agent reads the code itself. Values the
scanner read do appear: finding details (the setting a finding is about,
which can be most of a directive line, such as `protocols tls1.2` or a
`//go:debug` line), versions and names in the inventory, "could not check"
items, and the reasons in your suppression comments. In those
fields these are always hidden:

- everything between `scheme://` and the last `@` of a URL (user, password or
  a token used as the user name), and `user:password@` before `tcp(` or
  `unix(`;
- the rest of the text after a name containing `password`, `secret`,
  `token`, `credential` or `api_key` (so `DB_PASSWORD` and `client_secret`
  too) followed by `=`, `:` or `=>`, also inside quotes or escaped JSON;
- the rest of the text after the word `Authorization`;
- private key blocks.

Some well-known token shapes (AWS access key IDs, GitHub, GitLab, Slack and
Stripe tokens, OpenAI style `sk-` keys, `Bearer` and `Basic` credentials)
are hidden too, best effort. The filter can also hide harmless text, such as
a tag after an image named `tokenizer` or `myorg/token`. Do not put secrets in suppression
comments.

With `--snippets`, text and JSON reports add the finding's line, with every
quoted string hidden except short ones made only of algorithm, cipher suite
and protocol names (such as `"RS256"` or `"X25519MLKEM768"`), and runs of 40
or more key-like characters hidden too. Snippet redaction is a pattern match
and can miss a secret, so do not share a `--snippets` report outside your
team.

## Rules

Run `pq_scan.py --list-rules` for the current list.

| Rule | Default tier | Category | Title |
|---|---|---|---|
| `any.jose-kt` | high | key-transport | Classical key transport or agreement (JWE or WebCrypto) |
| `any.jose-sig` | medium | signature | JWT or JOSE classical signature algorithm |
| `any.kyber-draft` | low | obsolete-pq | Pre-standard hybrid group (Kyber draft) |
| `any.pq-present` | info | pq-present | Post-quantum algorithm referenced |
| `caddy.version-old` | high | runtime | Caddy version before hybrid default |
| `cfg.envoy-curves` | high | tls-config | Envoy ecdh_curves pinned |
| `cfg.godebug-env` | high | runtime | GODEBUG turns hybrid key exchange off |
| `cfg.ingress-nginx` | high | tls-config | ingress-nginx TLS setting blocks hybrid key exchange |
| `cfg.jdk-groups` | high | tls-config | JDK named groups pinned |
| `cfg.jdk-protocols` | high | tls-config | JDK TLS protocols capped below 1.3 |
| `cfg.node-tls-max` | high | tls-config | Node TLS capped below 1.3 |
| `cfg.tls-max-12` | high | tls-config | TLS capped below 1.3 |
| `cfg.traefik-curves` | high | tls-config | Traefik curvePreferences pinned |
| `cloud.aws-elb-policy` | high | tls-config | AWS load balancer TLS policy without post-quantum |
| `cs.dsa` | medium | signature | DSA signature (.NET) |
| `cs.ecdh` | high | key-agreement | ECDH key agreement (.NET) |
| `cs.ecdsa` | medium | signature | ECDSA signature (.NET) |
| `cs.legacy-cipher` | low | legacy-cipher | Legacy cipher or ECB mode (.NET) |
| `cs.rsa-encrypt` | high | key-transport | RSA encryption (.NET) |
| `cs.rsa-encrypt-legacy` | high | key-transport | RSA encryption (RSACryptoServiceProvider) |
| `cs.rsa-keygen` | medium | key-generation | RSA key (.NET) |
| `cs.rsa-sign` | medium | signature | RSA signature (.NET) |
| `cs.tls-max12` | high | tls-config | TLS restricted below 1.3 |
| `docker.openssl-old` | medium | runtime | Base image OpenSSL has no ML-KEM |
| `envoy.version-old` | high | runtime | Envoy version before hybrid default |
| `go.des` | low | legacy-cipher | DES or 3DES cipher |
| `go.dsa` | medium | signature | DSA signature or key |
| `go.ecdh` | high | key-agreement | ECDH or X25519 key agreement |
| `go.ecdsa` | medium | signature | ECDSA signature or key |
| `go.ed25519` | medium | signature | Ed25519 signature or key |
| `go.godebug-off` | high | runtime | GODEBUG turns hybrid key exchange off |
| `go.nacl-box` | high | key-agreement | NaCl box (X25519 key agreement) |
| `go.rc4` | low | legacy-cipher | RC4 cipher |
| `go.rsa-encrypt` | high | key-transport | RSA encryption |
| `go.rsa-keygen` | medium | key-generation | RSA key pair generated |
| `go.rsa-sign` | medium | signature | RSA signature |
| `go.tls-curves-pin` | high | tls-config | TLS key exchange groups pinned |
| `go.tls-max12` | high | tls-config | TLS capped below 1.3 |
| `go.version-old` | high | runtime | Go version keeps hybrid key exchange off |
| `go.x25519` | high | key-agreement | X25519 key agreement |
| `java.bc-lowlevel` | high | key-transport | Classical key transport or agreement (Bouncy Castle) |
| `java.bc-signer` | medium | signature | Classical signature (Bouncy Castle) |
| `java.key-agreement` | high | key-agreement | Key agreement (JCA) |
| `java.keygen` | medium | key-generation | Classical key pair generated (JCA) |
| `java.legacy-cipher` | low | legacy-cipher | Legacy cipher or ECB mode (JCA) |
| `java.named-groups` | high | tls-config | TLS named groups pinned |
| `java.rsa-cipher` | high | key-transport | RSA encryption (JCA Cipher) |
| `java.signature` | medium | signature | Classical signature (JCA) |
| `java.tls-protocols` | high | tls-config | TLS protocols restricted below 1.3 |
| `jdk.version-old` | medium | runtime | JDK release before hybrid TLS |
| `js.ecdh` | high | key-agreement | ECDH or DH key agreement (node:crypto) |
| `js.forge-rsa` | medium | key-generation | RSA key pair generated (node-forge) |
| `js.keygen` | medium | key-generation | Classical key pair generated (node:crypto) |
| `js.legacy-cipher` | low | legacy-cipher | Legacy cipher or ECB mode (node:crypto) |
| `js.rsa-encrypt` | high | key-transport | RSA encryption (node:crypto) |
| `js.sign` | medium | signature | Signature (node:crypto) |
| `js.tls-ecdh-curve` | high | tls-config | TLS key exchange groups pinned (ecdhCurve) |
| `js.tls-max12` | high | tls-config | TLS capped below 1.3 |
| `js.tweetnacl-box` | high | key-agreement | NaCl box (X25519 key agreement) |
| `js.webcrypto` | medium | signature | WebCrypto classical algorithm |
| `mail.groups-pinned` | high | tls-config | Mail server TLS groups pinned to classical curves |
| `node.version-old` | high | runtime | Node.js version without hybrid key exchange |
| `php.dh` | high | key-agreement | Diffie-Hellman key agreement (openssl) |
| `php.keygen` | medium | key-generation | Classical key pair generated (openssl) |
| `php.legacy-cipher` | low | legacy-cipher | Legacy cipher, ECB mode or mcrypt |
| `php.phpseclib` | medium | key-generation | Classical key pair generated (phpseclib) |
| `php.phpseclib-oaep` | high | key-transport | RSA encryption (phpseclib) |
| `php.rsa-encrypt` | high | key-transport | RSA encryption or envelope (openssl) |
| `php.rsa-private-encrypt` | medium | signature | Raw RSA private key operation (openssl) |
| `php.sign` | medium | signature | Signature (openssl) |
| `php.sodium-kx` | high | key-agreement | X25519 key agreement (sodium) |
| `php.sodium-sign` | medium | signature | Ed25519 signature (sodium) |
| `php.tls-max12` | high | tls-config | TLS restricted below 1.3 |
| `py.dh` | high | key-agreement | Finite field Diffie-Hellman |
| `py.dsa` | medium | signature | DSA key pair |
| `py.ec-keygen` | medium | key-generation | Elliptic curve key pair generated |
| `py.ecb` | low | legacy-cipher | ECB mode |
| `py.ecdh` | high | key-agreement | ECDH key agreement |
| `py.ecdsa` | medium | signature | ECDSA signature |
| `py.eddsa` | medium | signature | EdDSA signing key |
| `py.legacy-cipher` | low | legacy-cipher | Legacy cipher |
| `py.pycryptodome-ecb` | low | legacy-cipher | ECB mode (PyCryptodome) |
| `py.pycryptodome-keygen` | medium | key-generation | Classical key pair generated (PyCryptodome) |
| `py.pycryptodome-legacy` | low | legacy-cipher | Legacy cipher (PyCryptodome) |
| `py.pycryptodome-rsa-encrypt` | high | key-transport | RSA encryption (PyCryptodome) |
| `py.pycryptodome-sign` | medium | signature | Classical signature (PyCryptodome) |
| `py.rsa-keygen` | medium | key-generation | RSA key pair generated |
| `py.rsa-oaep` | high | key-transport | RSA encryption with OAEP |
| `py.rsa-pss` | medium | signature | RSA-PSS signature |
| `py.tls-groups-pin` | high | tls-config | TLS key exchange groups pinned |
| `py.tls-max12` | high | tls-config | TLS capped below 1.3 |
| `py.x25519` | high | key-agreement | X25519 or X448 key agreement |
| `rb.dh` | high | key-agreement | Diffie-Hellman or ECDH key agreement (OpenSSL::PKey) |
| `rb.ec-key` | medium | key-generation | Elliptic curve key (OpenSSL::PKey) |
| `rb.legacy-cipher` | low | legacy-cipher | Legacy cipher or ECB mode (OpenSSL::Cipher) |
| `rb.rbnacl-box` | high | key-agreement | X25519 box (RbNaCl) |
| `rb.rbnacl-sign` | medium | signature | Ed25519 signature (RbNaCl) |
| `rb.rsa-encrypt` | high | key-transport | RSA encryption (OpenSSL::PKey) |
| `rb.rsa-key` | medium | key-generation | RSA key (OpenSSL::PKey) |
| `rb.tls-max12` | high | tls-config | TLS capped below 1.3 |
| `rs.ecdh` | high | key-agreement | ECDH key agreement (RustCrypto) |
| `rs.ecdsa` | medium | signature | ECDSA signing key |
| `rs.ed25519-dalek` | medium | signature | Ed25519 signing key (ed25519-dalek) |
| `rs.legacy-cipher` | low | legacy-cipher | Legacy cipher |
| `rs.ring-agreement` | high | key-agreement | ECDH or X25519 key agreement (ring or aws-lc-rs) |
| `rs.ring-sign` | medium | signature | Classical signature (ring) |
| `rs.rsa-encrypt` | high | key-transport | RSA encryption (rsa crate) |
| `rs.rsa-keygen` | medium | key-generation | RSA key pair generated (rsa crate) |
| `rs.rsa-sign` | medium | signature | RSA signature (rsa crate) |
| `rs.rustls-ring` | high | tls-config | rustls with the ring provider |
| `rs.rustls-tls12-only` | high | tls-config | rustls limited to TLS 1.2 |
| `rs.x25519` | high | key-agreement | X25519 key agreement (x25519-dalek) |
| `rust.rustls-old` | high | runtime | rustls version without preferred hybrid key exchange |
| `rust.rustls-ring-only` | high | runtime | rustls built with ring only |
| `ssh.kex-classical` | high | tls-config | SSH key exchange limited to classical algorithms |
| `ssh.legacy-cipher` | low | legacy-cipher | Legacy SSH cipher enabled |
| `tls.groups-pinned` | high | tls-config | Key exchange groups pinned to classical curves |
| `tls.legacy-cipher` | low | legacy-cipher | Legacy cipher enabled in cipher string |
| `tls.no-tls13` | high | tls-config | TLS 1.3 disabled |
| `tls.static-rsa` | medium | key-transport | TLS 1.2 static RSA key exchange enabled |
