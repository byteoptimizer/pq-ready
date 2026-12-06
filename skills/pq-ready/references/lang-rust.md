# Rust

Facts checked on 2026-12-07.

## TLS with rustls

| rustls | With the aws-lc-rs provider |
|---|---|
| before 0.23.22 | no X25519MLKEM768 |
| 0.23.22 | X25519MLKEM768 supported, offered at low priority |
| 0.23.27 | `prefer-post-quantum` joins the default features: offered first |
| 0.23.28 | SECP256R1MLKEM768 available (opt in) |
| 0.23.37 | ML-KEM-1024 added |
| 0.23.44 | ML-DSA certificates on by default |
| 0.23.48 | prefers X25519MLKEM768 regardless of crate features |

The ring provider has no ML-KEM, and `rustls::crypto::ring::default_provider()`
is deprecated for that reason. A Cargo.lock that has rustls and ring but no
aws-lc-rs means the ring provider is in use.

Useful commands:

```
cargo tree -i rustls -e features
cargo tree -i ring
cargo tree -i aws-lc-rs
```

Fixes: update rustls to 0.23.27 or later, use the default aws-lc-rs provider
(`cargo tree -i ring` shows which dependency turns ring on; switch that
crate's TLS feature where it offers aws-lc-rs), and remove explicit
`rustls::crypto::ring::default_provider()` calls. Restricting
`with_protocol_versions` to TLS 1.2 rules out the hybrid.

## Application crypto

The `rsa`, `x25519-dalek`, `p256`/`p384` ECDH and `ring::agreement` APIs are
classical key transport or agreement (high). Signing crates such as
`ed25519-dalek` and `ring::signature` are classical signatures (plan).
Code under `#[cfg(test)]` is reported as test code.

We did not verify a specific Rust hybrid KEM crate for this guide. Use one
that is maintained and reviewed, or keep the classical scheme behind the
crypto-agile module until one is available.

## Sources

Checked on 2026-12-07.

- rustls defaults: https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html
- rustls aws-lc-rs default groups: https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/static.DEFAULT_KX_GROUPS.html
- rustls releases: https://github.com/rustls/rustls/releases
