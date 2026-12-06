# Which version turns hybrid key exchange on

Whether a service offers X25519MLKEM768 often depends on a version number, not
on your code. This page lists the minimum versions we could verify. Facts were
checked on 2026-12-07 against the sources at the end. If a runtime is not
listed, we could not verify it: test with `pq_probe.py` instead of assuming.

## Contents
- Language runtimes and TLS libraries
- OpenSSL in Linux distributions and base images
- How to check what you actually run
- Sources

## Language runtimes and TLS libraries

| Runtime or library | Hybrid TLS by default from | Notes |
|---|---|---|
| OpenSSL | 3.5.0 | Default groups prefer X25519MLKEM768 and the client sends X25519MLKEM768 and X25519 key shares. 3.5 is supported until 2030-04-08. 4.0.0 also adds SecP256r1MLKEM768 to the preferred set. |
| Go `crypto/tls` | Go 1.24, when `Config.CurvePreferences` is nil | The default follows the `go` line in the main module's go.mod, so `go 1.23` keeps it off even on a newer toolchain. `GODEBUG=tlsmlkem=0` turns it off. Go 1.26 also enables SecP256r1MLKEM768 and SecP384r1MLKEM1024 by default. |
| Node.js | 22.20.0, 24.5.0, 25.0.0, 26.0.0 and later on each line | These releases bundle OpenSSL 3.5. Node 18, 20, 21 and 23 never did. A custom `ecdhCurve` other than `auto` replaces the default list. |
| Python `ssl` | Whatever OpenSSL it is linked against, 3.5 or later | python.org Windows and macOS installers ship OpenSSL 3.5 from 3.13.16, 3.14.6 and 3.15.0. `SSLContext.set_ecdh_curve()` pins one group. |
| Java (JSSE) | JDK 27 (JEP 527) | X25519MLKEM768 is enabled and preferred by default. `jdk.tls.namedGroups` replaces the list. |
| Rust rustls (aws-lc-rs provider) | 0.23.27 | 0.23.22 to 0.23.26 support it at low priority. The ring provider has no ML-KEM. |
| Caddy | 2.10.0 | `curves` accepts `x25519mlkem768`. |
| Envoy | 1.40.0 | Added to the default `ecdh_curves` for upstream and downstream TLS. |
| Traefik | follows Go defaults when `curvePreferences` is unset | `curvePreferences` accepts the post-quantum names from v3.7.21; setting it replaces the defaults. |
| OpenSSH | 10.0 (`mlkem768x25519-sha256`) | 9.0 to 9.9 default to `sntrup761x25519-sha512@openssh.com`, also post-quantum. See ssh-and-mail.md. |
| Postfix | 3.10 with OpenSSL 3.5 | The default list includes X25519MLKEM768; the key share is sent when the server asks. See ssh-and-mail.md. |

Not verified, so not listed as "on by default": .NET `SslStream` on Linux,
PHP streams, Ruby `OpenSSL::SSL`, Android. They use the platform TLS library,
so the rows above for OpenSSL and the OS apply, but check with the probe. On
Windows, SChannel supports x25519_mlkem768 but does not enable it by default
(see lang-dotnet.md).

## OpenSSL in Linux distributions and base images

Programs linked against the system OpenSSL cannot offer ML-KEM when that
OpenSSL is older than 3.5. Distribution packages of Python, PHP, Ruby, nginx,
Apache, HAProxy and curl are typical examples, and so is .NET on Linux (see
lang-dotnet.md). Official Node.js builds bundle their own OpenSSL instead;
builds that link an external OpenSSL follow that library.

| Distribution | OpenSSL |
|---|---|
| Debian 11 bullseye | 1.1 |
| Debian 12 bookworm | 3.0 |
| Debian 13 trixie | 3.5 |
| Ubuntu 20.04 | 1.1 |
| Ubuntu 22.04 | 3.0 |
| Ubuntu 24.04 | 3.0 |
| Ubuntu 25.10 | 3.5 |
| Ubuntu 26.04 | 3.5 |
| Ubuntu 26.10 | 4.0 |
| Alpine 3.19 | 3.1 |
| Alpine 3.20 and 3.21 | 3.3 |
| Alpine 3.22 and 3.23 | 3.5 |
| RHEL 9 | 3.0 at 9.0, 3.2 from 9.5, 3.5 from 9.7 (hybrid ML-KEM groups added to the default list) |
| RHEL 10 | 3.2 at 10.0, 3.5 from 10.1. In FIPS mode only SecP256r1MLKEM768 and SecP384r1MLKEM1024 work, not X25519MLKEM768 |
| Amazon Linux 2023 | 3.5 since release 2023.10.20260330 |

Docker tags such as `python:3.12-slim` or `nginx:1.27` do not name the OS
release, and the OS behind them changes over time. The scanner reports those
as "could not check". Pin a tag that names the release (`-trixie`,
`-alpine3.22`, `ubuntu:26.04`) or check the image directly.

## How to check what you actually run

```
openssl version
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
node -p process.versions.openssl
go version
java -version
docker run --rm <image> openssl version
```

For Go binaries, the `go` line that counts is the one in the main module's
go.mod at build time.

## Sources

Checked on 2026-12-07.

- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes/
- OpenSSL `SSL_CTX_set1_groups` (default groups and key shares): https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
- OpenSSL release strategy (3.5 LTS end date): https://openssl-library.org/policies/releasestrat/
- OpenSSL 4.0 and 4.1 changes: https://github.com/openssl/openssl/blob/openssl-4.1/CHANGES.md
- Go 1.24 release notes: https://go.dev/doc/go1.24
- Go 1.26 release notes: https://go.dev/doc/go1.26
- Go GODEBUG and the go.mod go line: https://go.dev/doc/godebug
- Node.js release index with bundled OpenSSL per release: https://nodejs.org/dist/index.json
- Node.js 22 changelog (22.20.0, OpenSSL 3.5.2): https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V22.md
- Node.js 24 changelog (24.5.0, OpenSSL 3.5.1): https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md
- Node.js `tls` (`ecdhCurve`): https://nodejs.org/api/tls.html
- Python `ssl`: https://docs.python.org/3.15/library/ssl.html
- Python changelogs (installer OpenSSL): https://docs.python.org/3.13/whatsnew/changelog.html , https://docs.python.org/3.15/whatsnew/changelog.html
- CPython `set_ecdh_curve` implementation: https://github.com/python/cpython/blob/main/Modules/_ssl.c
- JEP 527: https://openjdk.org/jeps/527
- rustls defaults: https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html
- rustls releases: https://github.com/rustls/rustls/releases
- Caddy v2.10.0: https://github.com/caddyserver/caddy/releases/tag/v2.10.0
- Envoy 1.40.0: https://www.envoyproxy.io/docs/envoy/latest/version_history/v1.40/v1.40.0
- Traefik TLS options: https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/
- Traefik v3.7 migration notes: https://doc.traefik.io/traefik/v3.7/migrate/v3/
- Debian OpenSSL packages: https://packages.debian.org/source/bookworm/openssl , https://packages.debian.org/source/trixie/openssl , https://packages.debian.org/source/bullseye/openssl
- Ubuntu OpenSSL packages: https://launchpad.net/ubuntu/+source/openssl
- Alpine OpenSSL packages: https://pkgs.alpinelinux.org/packages?name=openssl&branch=v3.22&repo=main&arch=x86_64
- RHEL 9.0, 9.5 and 9.7 release notes: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/9.0_release_notes/index , https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/9.5_release_notes/index , https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.7_release_notes/new-features
- RHEL 10.0 errata and 10.1 PQC article: https://access.redhat.com/errata/RHBA-2025:16444 , https://access.redhat.com/articles/7119430
- Amazon Linux 2023 release notes: https://docs.aws.amazon.com/linux/al2023/release-notes/relnotes-2023.10.20260330.html
