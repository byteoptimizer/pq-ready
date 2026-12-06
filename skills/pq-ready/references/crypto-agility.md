# One crypto-agile module

When an application does its own encryption, key wrapping or signing in more
than one place, move the algorithm choice into one module before adding
anything post-quantum. Then the hybrid is one change in one place, and the
next change (a new parameter set, a library swap) is too.

Skip this for TLS settings and for code that only calls one library function
in one place: change those directly.

## Contents
- Shape of the module
- Rolling out a new algorithm
- Hybrid key encapsulation
- Size and format limits
- Tests to add
- Example

## Shape of the module

1. **Intent-level functions.** Callers ask for `seal(plaintext, recipient)`,
   `open(envelope)`, `wrap_key(key, recipient)`, `sign(data)`,
   `verify(data, signature)`. They never name an algorithm.
2. **Stable algorithm identifiers.** A small registry maps identifiers such as
   `rsa-oaep-sha256-v1` or `hybrid-kem-v1` to implementations from the platform
   or a maintained library.
3. **Self-describing output.** Every envelope or signature starts with a format
   version, the algorithm identifier and a key identifier. Never infer the
   algorithm from length or position.
4. **Writer from configuration, readers from an allow-list.** One configured
   algorithm is used for new data. Readers accept a list of known algorithms
   and reject anything else, which also blocks downgrade tricks.
5. **No algorithm code outside the module.** The scanner can confirm this: after
   the move, classical findings should only point into the module (suppress
   them there with a reason).

## Rolling out a new algorithm

1. Add the new algorithm as a reader everywhere and deploy.
2. When every reader can handle it, switch the writer in configuration.
3. Re-encrypt or re-sign old data lazily on access or with a batch job that is
   idempotent, resumable and has a dry-run mode. Log counts, never contents.
4. Remove the old algorithm from the reader allow-list only when no data and
   no peer needs it any more. That last step is a separate, explicit decision
   by the user.

Never skip step 1: switching the writer before readers are ready breaks
decryption for older services and clients.

## Hybrid key encapsulation

For data at rest and application-level encryption, use a hybrid KEM that a
maintained library provides, for example HPKE with a post-quantum hybrid KEM
where your platform supports it (Go 1.26 `crypto/hpke`, Node 26.10 WebCrypto
hybrid KEMs, .NET 11 `CompositeMLKem` and `Hpke`, both experimental).

Do not combine an ML-KEM shared secret and an X25519 shared secret yourself by
concatenating, XORing or hashing them. Combiners have subtle requirements, and
getting them wrong can make the hybrid weaker than either part. If no library
offers a hybrid on your platform yet, keep the classical scheme behind the
module, record the gap in the report and revisit.

## Size and format limits

Post-quantum values are much larger than classical ones:

| Value | Size in bytes |
|---|---|
| ML-KEM-768 encapsulation key | 1184 |
| ML-KEM-768 ciphertext | 1088 |
| ML-DSA-65 public key | 1952 |
| ML-DSA-65 signature | 3309 |
| X25519 public key, for comparison | 32 |

Check database column types, cookie and header limits, JWT and URL lengths,
message queue size limits and anything that base64-encodes these values.

## Tests to add

- round trip for every algorithm in the registry;
- old data written before the change still opens with the new code;
- tampered header, ciphertext or signature fails closed;
- unknown or disallowed algorithm identifiers are rejected;
- wrong key fails;
- a reader configured without the new algorithm refuses it cleanly (for
  staged rollouts).

## Example

Language-neutral sketch:

```
REGISTRY = {
  "rsa-oaep-sha256-v1": RsaOaepWrap(),      # existing, read and write today
  "hybrid-kem-v1":      LibraryHybridKem(),  # new, from a maintained library
}
WRITE_ALG   = config("crypto.write_alg", default="rsa-oaep-sha256-v1")
READ_ALLOW  = config("crypto.read_algs", default=["rsa-oaep-sha256-v1", "hybrid-kem-v1"])

def wrap_key(data_key, recipient):
    alg = REGISTRY[WRITE_ALG]
    body = alg.wrap(data_key, recipient.public_key_for(WRITE_ALG))
    return header(version=1, alg=WRITE_ALG, key_id=recipient.key_id) + body

def unwrap_key(envelope, keyring):
    h, body = parse_header(envelope)            # rejects unknown versions
    if h.alg not in READ_ALLOW:
        raise UnsupportedAlgorithm(h.alg)       # fail closed
    return REGISTRY[h.alg].unwrap(body, keyring.private_key(h.key_id, h.alg))
```

Sizes are from FIPS 203 (Table 3) and FIPS 204 (Table 2):
https://csrc.nist.gov/pubs/fips/203/final ,
https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (checked on 2026-12-07).
