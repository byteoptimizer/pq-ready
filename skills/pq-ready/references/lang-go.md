# Go

Facts checked on 2026-12-07.

## TLS (`crypto/tls`)

| Go | What changed |
|---|---|
| 1.23 | Draft `X25519Kyber768Draft00` on by default (obsolete now) |
| 1.24 | `X25519MLKEM768` on by default when `Config.CurvePreferences` is nil; `GODEBUG=tlsmlkem=0` turns it off; new `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024) |
| 1.25 | `ConnectionState.CurveID` reports the negotiated key exchange |
| 1.26 | `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` on by default (`tlssecpmlkem=0` turns them off); new `crypto/hpke` with post-quantum hybrid KEMs |
| 1.27 | `crypto/mldsa`; ML-DSA keys and signatures in `crypto/x509`; ML-DSA signatures in TLS 1.3; `MLKEM1024` available but only when listed in `CurvePreferences` |

The trap: default GODEBUG values follow the `go` line of the main module's
go.mod, not the toolchain. A program whose go.mod says `go 1.23` keeps the
hybrid off even when built with Go 1.27. A `godebug default=go1.23` line or a
`//go:debug tlsmlkem=0` directive does the same.

Fixes, smallest first:
1. Raise the `go` line to 1.24 or later (and the toolchain), run the tests.
2. Remove `CurvePreferences` so the defaults apply, or put
   `tls.X25519MLKEM768` first:
   ```go
   cfg := &tls.Config{
       MinVersion:       tls.VersionTLS12,
       CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
   }
   ```
3. Remove `MaxVersion: tls.VersionTLS12`.
4. In tests on Go 1.25 or later, assert
   `conn.ConnectionState().CurveID == tls.X25519MLKEM768`.

For a library module the go.mod of each program that imports it decides, so
the scanner reports a library's old `go` line at medium.

## Application crypto

- Hybrid encryption to a public key: `crypto/hpke` (Go 1.26) supports
  post-quantum hybrid KEMs. Use it instead of combining `crypto/mlkem` and
  `crypto/ecdh` by hand.
- `crypto/mlkem` (Go 1.24) gives raw ML-KEM when a protocol asks for it.
- Signatures: `crypto/mldsa` (Go 1.27). See signatures.md before moving.

## Sources

Checked on 2026-12-07.

- Go 1.23: https://go.dev/doc/go1.23
- Go 1.24: https://go.dev/doc/go1.24
- Go 1.25: https://go.dev/doc/go1.25
- Go 1.26: https://go.dev/doc/go1.26
- Go 1.27: https://go.dev/doc/go1.27
- GODEBUG and go.mod: https://go.dev/doc/godebug
