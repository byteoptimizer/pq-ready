# TLS servers, proxies and edge services

How to get hybrid key exchange (X25519MLKEM768) on the servers that terminate
TLS for you. Hybrid groups are defined for TLS 1.3 only (RFC 10024), so TLS 1.3
must be enabled everywhere you want them. Facts checked on 2026-12-07.

## Contents
- General rules
- nginx
- Apache httpd
- Caddy
- HAProxy
- Traefik and Envoy
- AWS load balancers and CloudFront
- Cloudflare
- Sources

## General rules

1. Upgrade the TLS library first (OpenSSL 3.5 or later, see runtimes.md). A
   config change alone cannot add ML-KEM to an old library.
2. Prefer the library defaults. OpenSSL 3.5 already prefers X25519MLKEM768.
   An explicit group list is the most common reason a capable server still
   negotiates X25519.
3. If you must list groups, put `X25519MLKEM768` first and keep `X25519` and
   a NIST curve after it, so older clients still connect.
4. Keep TLS 1.2 enabled for old clients unless the user decides otherwise.
   Hybrid needs TLS 1.3, but turning TLS 1.2 off is a separate decision.
5. Verify with `pq_probe.py tls <host>` after the change is live: the browser
   probe should get X25519MLKEM768 and the classical probe should still
   connect.

TLS 1.2 cipher lists are a separate, classical concern. OpenSSL's `DEFAULT`,
`HIGH` and `ALL` lists include static RSA key exchange suites, which have no
forward secrecy; run `openssl ciphers -v HIGH` and look for `Kx=RSA` to see
them. Add `!kRSA` if you want them gone. `HIGH` and `ALL` also include
anonymous suites unless the string has `!aNULL`.

The hybrid key share is larger than a classical one (1216 bytes from the
client for X25519MLKEM768: a 1184 byte ML-KEM-768 encapsulation key plus 32
bytes of X25519), so the ClientHello can span more than one TCP segment. If
the probe works directly but fails through a middlebox, look at that device.

## nginx

The default `ssl_ecdh_curve` is `auto`, which uses OpenSSL's built in list, and
the default `ssl_protocols` is `TLSv1.2 TLSv1.3` (TLS 1.3 is in the default
since 1.23.4). With nginx linked to OpenSSL 3.5 or later, the simplest
setup is to leave both unset.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
# Either leave ssl_ecdh_curve unset (auto), or list the hybrid first:
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

`ssl_conf_command Groups ...` (nginx 1.19.4 and later) and `ssl_conf_command
MaxProtocol ...` go straight to OpenSSL and override the above. The scanner
checks `ssl_protocols`, `ssl_ecdh_curve`, `ssl_conf_command` and the `proxy_`,
`grpc_` and `uwsgi_` variants used for upstream connections.

## Apache httpd

`SSLProtocol` defaults to `all -SSLv3`, which includes TLS 1.3. Groups are set
through OpenSSL's configuration interface:

```apache
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

`SSLOpenSSLConfCmd` needs httpd 2.4.8 or later. Its `Groups` command sets the
supported groups list (`Curves` is a synonym). The httpd manual does not say
what groups httpd uses when none are set, so verify with the probe instead of
assuming the OpenSSL defaults apply.

## Caddy

Caddy 2.10.0 and later offer `x25519mlkem768` by default. If a site sets
`curves`, include it:

```caddyfile
tls {
	protocols tls1.2 tls1.3
	curves x25519mlkem768 x25519 secp256r1
}
```

`protocols <min> [<max>]` defaults to `tls1.2` to `tls1.3`; a maximum of
`tls1.2` rules out the hybrid.

## HAProxy

`curves` on a `bind` line and `ssl-default-bind-curves` in `global` set the
group list. `ssl-max-ver TLSv1.2`, `no-tlsv13` and `force-tlsv12` rule out
TLS 1.3. The HAProxy manual does not mention ML-KEM groups or say which groups
are used when `curves` is unset, so after upgrading the OpenSSL HAProxy is
built with, check the result with the probe before and after any `curves`
change.

## Traefik and Envoy

- **Traefik** uses the Go defaults, which include X25519MLKEM768, when
  `curvePreferences` is not set. Setting it replaces the defaults. From v3.7.21
  it accepts the post-quantum names:
  ```yaml
  tls:
    options:
      default:
        curvePreferences:
          - X25519MLKEM768
          - X25519
          - CurveP256
  ```
- **Envoy** 1.40.0 added X25519MLKEM768 to the default `ecdh_curves` for
  upstream and downstream TLS, including FIPS builds. A runtime flag,
  `envoy.reloadable_features.pqc_default_ecdh_curves`, can turn the new
  default off. Older versions need `ecdh_curves` set explicitly; we could not
  verify from which version Envoy accepts the name there.

## AWS load balancers and CloudFront

- Application and Network Load Balancers have post-quantum security policies
  whose names end in `-PQ-2025-09`, for example
  `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`. They support X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 on TLS 1.3. The console default is
  a PQ policy, but the default for the CLI, CloudFormation and CDK is still
  `ELBSecurityPolicy-2016-08`, so infrastructure code usually needs an
  explicit change. The scanner flags `ssl_policy` and `SslPolicy` values
  without `-PQ-`.
- ALB also has CNSA 2.0 oriented FIPS policies, for example
  `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07`.
- CloudFront supports X25519MLKEM768 and SecP256r1MLKEM768 to viewers on TLS
  1.3. Its connections to your origin list only classical groups, so the
  origin hop stays classical.

## Cloudflare

Cloudflare offers post-quantum key agreement to visitors on TLS 1.3 (a
connection is only post-quantum when the client supports it too). For
connections to origins, automatic key exchange is on for existing and new
zones and prefers post-quantum when the origin supports it. The origin still
needs a capable TLS stack for that hop to be hybrid.

## Sources

Checked on 2026-12-07.

- RFC 10024, hybrid ECDHE-MLKEM for TLS 1.3: https://www.rfc-editor.org/rfc/rfc10024.html
- IANA TLS Supported Groups registry: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml
- nginx SSL module: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
- Apache httpd mod_ssl: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html
- OpenSSL `SSL_CONF_cmd` (Groups, Curves, MaxProtocol): https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/
- OpenSSL default groups: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
- Caddy `tls` directive: https://caddyserver.com/docs/caddyfile/directives/tls
- Caddy v2.10.0: https://github.com/caddyserver/caddy/releases/tag/v2.10.0
- HAProxy 3.2 configuration manual: https://docs.haproxy.org/3.2/configuration.html
- Traefik TLS options: https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/
- Traefik v3.7 migration: https://doc.traefik.io/traefik/v3.7/migrate/v3/
- Envoy 1.40.0 release notes: https://www.envoyproxy.io/docs/envoy/latest/version_history/v1.40/v1.40.0
- ALB security policies: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
- NLB security policies: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
- CloudFront viewer protocols and ciphers: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
- CloudFront to origin: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-ciphers-cloudfront-to-origin.html
- Cloudflare post-quantum overview: https://developers.cloudflare.com/ssl/post-quantum-cryptography/
- Cloudflare post-quantum to origins: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/
