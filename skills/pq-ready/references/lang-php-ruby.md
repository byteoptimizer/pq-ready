# PHP and Ruby

Facts checked on 2026-12-07.

## PHP

- TLS in PHP streams and curl goes through the OpenSSL that PHP is linked
  against, so OpenSSL 3.5 or later is the first requirement (see runtimes.md).
- `crypto_method => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT` alone and
  `CURL_SSLVERSION_MAX_TLSv1_2` cap TLS at 1.2.
- The `ecdh_curve` stream context option dates from PHP 5.6 and is no longer
  described in the current manual; we could not verify how it affects TLS 1.3
  groups, so the scanner does not flag it.
- The openssl extension has no ML-KEM or ML-DSA functions in PHP 8.4, 8.5 or
  8.6. PHP 8.4 added Curve25519 and Curve448 keys.
- PHP 8.6.0 (2026-11-19) adds the libsodium 1.0.22 KEM APIs, X-Wing and
  ML-KEM-768, to the sodium extension. X-Wing is a hybrid KEM that combines
  X25519 and ML-KEM-768; it is an individual Internet-Draft, not an IETF
  standard.
- `sodium_crypto_box*`, `sodium_crypto_kx_*` and `sodium_crypto_scalarmult`
  are X25519 key agreement (high). `openssl_public_encrypt` and `openssl_seal`
  are RSA key transport (high).

## Ruby

- `OpenSSL::SSL` uses the linked OpenSSL; OpenSSL 3.5 or later is the first
  requirement.
- The openssl gem 4.0.0 renames `SSLContext#ecdh_curves=` to `#groups=` (the
  old name stays as an alias) and adds `SSLSocket#group` to read the
  negotiated group. Ruby 4.0.0 (2025-12-25) ships openssl 4.0.0.
- `ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION` caps TLS at 1.2.
- `public_encrypt` and `private_decrypt` on RSA keys are key transport (high).
- We could not verify ML-KEM or ML-DSA support through `OpenSSL::PKey` in the
  gem's documentation, so this guide makes no claim about it.

## Sources

Checked on 2026-12-07.

- PHP 8 changelog: https://www.php.net/ChangeLog-8.php
- PHP 5 changelog (`ecdh_curve`): https://www.php.net/ChangeLog-5.php
- PHP SSL context options: https://www.php.net/manual/en/context.ssl.php
- X-Wing Internet-Draft: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- Ruby openssl gem history: https://github.com/ruby/openssl/blob/master/History.md
- `SSLContext` (Ruby 4.0): https://docs.ruby-lang.org/en/4.0/OpenSSL/SSL/SSLContext.html
- Ruby 4.0.0 release: https://www.ruby-lang.org/en/news/2025/12/25/ruby-4-0-0-released/
