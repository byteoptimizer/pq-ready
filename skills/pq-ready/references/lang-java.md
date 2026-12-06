# Java and Kotlin

Kotlin on the JVM uses the same JCA and JSSE APIs, so everything here applies.
Facts checked on 2026-12-07.

## TLS (JSSE)

- JDK 27 (generally available 2026-09-15) delivers JEP 527: X25519MLKEM768 is
  enabled by default and is the most preferred group for TLS 1.3.
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 are added but not enabled by default.
- Earlier JDKs have no hybrid TLS groups unless your vendor backported them.
- `jdk.tls.namedGroups` lists the enabled groups in preference order; when it
  is set it replaces the defaults. On JDK 27:
  `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1`
- `SSLSocket.setEnabledProtocols(...)` enables only the protocols you pass, so
  include `"TLSv1.3"`. `jdk.tls.client.protocols` works the same way for
  clients.
- `SSLParameters.setNamedGroups(...)` without the hybrid pins classical groups.

## Application crypto

| Feature | Where |
|---|---|
| ML-KEM (`KeyPairGenerator.getInstance("ML-KEM")`, `KEM.getInstance("ML-KEM")`) | JDK 24, JEP 496 |
| ML-DSA (`Signature.getInstance("ML-DSA")`), keytool can create ML-DSA keys and certificates | JDK 24, JEP 497 |
| ML-DSA signed JAR files | JDK 26 |
| ML-KEM, ML-DSA and SLH-DSA in the Bouncy Castle provider | Bouncy Castle 1.79 |
| BCJSSE lists X25519MLKEM768 first among its default groups | Bouncy Castle 1.87 |

JEP 496 and 497 do not cover TLS; they are for application use. The default
parameter sets are ML-KEM-768 and ML-DSA-65.

Compatibility note: JDK 27 changed the default private key encoding for ML-KEM
and ML-DSA to the seed form (RFC 9881 and RFC 9935), and keys written by JDK 27
are not accepted by older releases by default. Test key storage across the
JDK versions you run.

Reading the scanner output:
- `Cipher.getInstance("RSA/ECB/OAEPWith...")` is RSA encryption (high). The
  `ECB` in that name is the JDK's label for RSA, not a legacy block mode.
- `Cipher.getInstance("AES")` means AES/ECB/PKCS5Padding in the JDK (low).
- `KeyPairGenerator.getInstance("EC")` alone does not say whether the key
  signs or agrees; the scanner drops it when the same file shows the use.

## Android

We could not find Android documentation that says when Android's TLS stack
offers X25519MLKEM768 by default, so this guide makes no claim about it.

## Sources

Checked on 2026-12-07.

- JEP 496: https://openjdk.org/jeps/496
- JEP 497: https://openjdk.org/jeps/497
- JEP 527: https://openjdk.org/jeps/527
- JDK 27 project page: https://openjdk.org/projects/jdk/27/
- JDK 27 release notes: https://www.oracle.com/java/technologies/javase/27-relnote-issues.html
- JDK 26 release notes: https://www.oracle.com/java/technologies/javase/26-relnote-issues.html
- JSSE reference guide (JDK 27): https://docs.oracle.com/en/java/javase/27/security/java-secure-socket-extension-jsse-reference-guide.html
- `SSLSocket` API: https://docs.oracle.com/en/java/javase/27/docs/api/java.base/javax/net/ssl/SSLSocket.html
- Bouncy Castle Java releases: https://www.bouncycastle.org/download/bouncy-castle-java/
