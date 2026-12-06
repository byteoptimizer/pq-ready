"""Code rules: classical public-key use, legacy ciphers and TLS settings in
application code.

Every rule keys on a specific API call, constant or exact string literal, and
most rules only apply when the file imports the library in question. Rules run
on code with comments removed (see source.py), so prose never matches.

Tiers:
  high    confidentiality exposed to "harvest now, decrypt later" (key
          exchange or key transport with a classical algorithm), or a setting
          that blocks hybrid key exchange.
  medium  classical signatures and key pairs whose use is not visible here.
  low     legacy ciphers and other hygiene items to fix while you are there.
  info    inventory: post-quantum algorithms already in use, versions.
"""

import re
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, List, Optional, Tuple

from .model import define

CODE_LANGS = ("python", "go", "rust", "javascript", "java", "kotlin", "csharp", "php", "ruby")
JVM = frozenset({"java", "kotlin"})
ALL_CODE = frozenset(CODE_LANGS)

PQ_GROUP_RE = re.compile(r"mlkem|ml-kem|ml_kem", re.I)


@dataclass(frozen=True)
class Rule:
    id: str
    langs: FrozenSet[str]
    pattern: "re.Pattern[str]"
    tier: str
    category: str
    algorithm: str
    title: str
    reason: str
    fix: str
    ref: str
    requires: Optional["re.Pattern[str]"] = None
    go_pkg: Optional[str] = None
    # Also match inside string literals (for algorithm names, not calls).
    in_strings: bool = False
    # Returns overrides (tier, algorithm, category, title) or None to skip.
    classify: Optional[Callable[["re.Match[str]"], Optional[Dict[str, str]]]] = None


RULES: List[Rule] = []

# Reasons shared by many rules. Kept short and specific.
WHY_KT = ("Classical key transport: anyone who records this ciphertext today can "
          "recover the key once a large quantum computer exists (harvest now, decrypt later).")
WHY_KA = ("Classical key agreement: recorded traffic or stored ciphertext protected by "
          "this shared secret can be decrypted later by a quantum attacker (harvest now, decrypt later).")
WHY_SIG = ("Classical signature: not exposed to harvest now, decrypt later, but forgeable "
           "once a large quantum computer exists. Plan the move; it is not urgent unless "
           "the signature must stay trusted for many years.")
WHY_KEYGEN = ("Classical key pair. Its risk depends on how it is used: encryption or key "
              "transport is a harvest now, decrypt later target, signing is not. "
              "No use was found in this file, so check the callers.")
WHY_LEGACY = ("Legacy cipher with known classical weaknesses. Not a quantum issue, but fix it "
              "while you touch this code so the migration does not carry it forward.")
WHY_TLS_MAX = ("Caps TLS below 1.3. Hybrid key exchange (X25519MLKEM768) exists only in TLS 1.3, "
               "so this connection can never use it.")
WHY_TLS_GROUPS = ("Pins the key exchange groups to classical curves only, which overrides library "
                  "defaults that may already include X25519MLKEM768.")

FIX_HYBRID_TLS = "Allow TLS 1.3 and keep the library default groups, or list X25519MLKEM768 first."
FIX_KEM = ("Move to a hybrid KEM (ML-KEM plus X25519) from a maintained library, behind one "
           "crypto-agile module, and keep reading old data.")
FIX_SIG = ("Keep it for now. Track it in the plan; move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) "
           "when your platform and the verifying parties support them.")
FIX_LEGACY = "Use AES-GCM or ChaCha20-Poly1305 from the same library."


def R(id: str, langs, pattern: str, tier: str, category: str, algorithm: str, title: str,
      reason: str, fix: str, ref: str, requires: Optional[str] = None, flags: int = 0,
      go_pkg: Optional[str] = None, in_strings: bool = False,
      classify: Optional[Callable[["re.Match[str]"], Optional[Dict[str, str]]]] = None) -> None:
    define(id, tier, category, title, reason, fix, ref)
    RULES.append(Rule(
        id=id,
        langs=frozenset(langs) if not isinstance(langs, frozenset) else langs,
        pattern=re.compile(pattern, re.M | flags),
        tier=tier, category=category, algorithm=algorithm, title=title,
        reason=reason, fix=fix, ref=ref,
        requires=re.compile(requires, re.M) if requires else None,
        go_pkg=go_pkg, in_strings=in_strings, classify=classify,
    ))


def _no_pq(group: int) -> Callable[["re.Match[str]"], Optional[Dict[str, str]]]:
    """Skip the match when the captured list already names an ML-KEM group."""
    def check(m: "re.Match[str]") -> Optional[Dict[str, str]]:
        return None if PQ_GROUP_RE.search(m.group(group) or "") else {}
    return check


# ---------------------------------------------------------------- Python
PY = {"python"}
PY_REF = "references/lang-python.md"
PYCA = r"\bfrom\s+cryptography\b|\bimport\s+cryptography\b"
PYCRYPTODOME = r"\bfrom\s+Crypto(?:dome)?\.|\bimport\s+Crypto(?:dome)?\b"

R("py.rsa-oaep", PY, r"\bpadding\.OAEP\s*\(", "high", "key-transport", "RSA",
  "RSA encryption with OAEP", WHY_KT, FIX_KEM, PY_REF, requires=PYCA)
R("py.rsa-keygen", PY, r"\brsa\.generate_private_key\s*\(", "medium", "key-generation", "RSA",
  "RSA key pair generated", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", PY_REF,
  requires=PYCA)
R("py.ecdh", PY, r"\bec\.ECDH\s*\(", "high", "key-agreement", "ECDH",
  "ECDH key agreement", WHY_KA, FIX_KEM, PY_REF, requires=PYCA)
R("py.x25519", PY, r"\b(X25519|X448)PrivateKey\.(generate|from_private_bytes)\s*\(", "high", "key-agreement", "X25519",
  "X25519 or X448 key agreement", WHY_KA, FIX_KEM, PY_REF, requires=PYCA,
  classify=lambda m: {"algorithm": m.group(1)})
R("py.dh", PY, r"\bdh\.(generate_parameters|DHParameterNumbers)\s*\(", "high", "key-agreement", "DH",
  "Finite field Diffie-Hellman", WHY_KA, FIX_KEM, PY_REF, requires=PYCA)
R("py.ec-keygen", PY, r"\bec\.generate_private_key\s*\(", "medium", "key-generation", "EC",
  "Elliptic curve key pair generated", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", PY_REF,
  requires=PYCA)
R("py.ecdsa", PY, r"\bec\.ECDSA\s*\(", "medium", "signature", "ECDSA",
  "ECDSA signature", WHY_SIG, FIX_SIG, PY_REF, requires=PYCA)
R("py.rsa-pss", PY, r"\bpadding\.PSS\s*\(", "medium", "signature", "RSA",
  "RSA-PSS signature", WHY_SIG, FIX_SIG, PY_REF, requires=PYCA)
R("py.eddsa", PY, r"\b(Ed25519|Ed448)PrivateKey\.(generate|from_private_bytes)\s*\(", "medium", "signature", "Ed25519",
  "EdDSA signing key", WHY_SIG, FIX_SIG, PY_REF, requires=PYCA,
  classify=lambda m: {"algorithm": m.group(1)})
R("py.dsa", PY, r"\bdsa\.generate_private_key\s*\(", "medium", "signature", "DSA",
  "DSA key pair", WHY_SIG, FIX_SIG, PY_REF, requires=PYCA)
R("py.legacy-cipher", PY, r"\balgorithms\.(TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)\s*\(", "low", "legacy-cipher", "3DES",
  "Legacy cipher", WHY_LEGACY, FIX_LEGACY, PY_REF, requires=PYCA,
  classify=lambda m: {"algorithm": m.group(1)})
R("py.ecb", PY, r"\bmodes\.ECB\s*\(", "low", "legacy-cipher", "AES-ECB",
  "ECB mode", "ECB leaks patterns in the plaintext. Not a quantum issue; fix it while you are here.",
  FIX_LEGACY, PY_REF, requires=PYCA)
# PyCryptodome: the same module name PKCS1_v1_5 exists under Cipher and Signature,
# so the import decides which rule applies.
R("py.pycryptodome-rsa-encrypt", PY, r"\b(PKCS1_OAEP|PKCS1_v1_5)\.new\s*\(", "high", "key-transport", "RSA",
  "RSA encryption (PyCryptodome)", WHY_KT, FIX_KEM, PY_REF,
  requires=r"\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\s+[^\n]*\bPKCS1_(OAEP|v1_5)\b")
R("py.pycryptodome-sign", PY, r"\b(pss|pkcs1_15|PKCS1_v1_5|PKCS1_PSS|DSS|eddsa)\.new\s*\(", "medium", "signature", "RSA",
  "Classical signature (PyCryptodome)", WHY_SIG, FIX_SIG, PY_REF,
  requires=r"\bfrom\s+Crypto(?:dome)?\.Signature\s+import\b",
  classify=lambda m: {"algorithm": {"DSS": "ECDSA", "eddsa": "EdDSA"}.get(m.group(1), "RSA")})
R("py.pycryptodome-keygen", PY, r"\b(RSA|ECC|DSA)\.generate\s*\(", "medium", "key-generation", "RSA",
  "Classical key pair generated (PyCryptodome)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.",
  PY_REF, requires=r"\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\b",
  classify=lambda m: {"algorithm": {"ECC": "EC"}.get(m.group(1), m.group(1))})
R("py.pycryptodome-legacy", PY, r"\b(DES3|DES|ARC4|ARC2|Blowfish|CAST)\.new\s*\(", "low", "legacy-cipher", "3DES",
  "Legacy cipher (PyCryptodome)", WHY_LEGACY, FIX_LEGACY, PY_REF,
  requires=r"\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\b",
  classify=lambda m: {"algorithm": m.group(1)})
R("py.pycryptodome-ecb", PY, r"\bAES\.MODE_ECB\b", "low", "legacy-cipher", "AES-ECB",
  "ECB mode (PyCryptodome)", "ECB leaks patterns in the plaintext. Not a quantum issue; fix it while you are here.",
  FIX_LEGACY, PY_REF, requires=PYCRYPTODOME)
R("py.tls-max12", PY,
  r"\.maximum_version\s*=\s*ssl\.TLSVersion\.(TLSv1_2|TLSv1_1|TLSv1|SSLv3)\b"
  r"|\bssl\.PROTOCOL_TLSv1(_1|_2)?\b|\bssl\.OP_NO_TLSv1_3\b",
  "high", "tls-config", "TLS", "TLS capped below 1.3", WHY_TLS_MAX, FIX_HYBRID_TLS, PY_REF,
  requires=r"\bimport\s+ssl\b|\bfrom\s+ssl\s+import\b")
R("py.tls-groups-pin", PY, r"\.set_ecdh_curve\s*\(\s*([^)]*)\)|\.set_groups\s*\(\s*([^)]*)\)",
  "high", "tls-config", "TLS", "TLS key exchange groups pinned", WHY_TLS_GROUPS, FIX_HYBRID_TLS, PY_REF,
  requires=r"\bimport\s+ssl\b|\bfrom\s+ssl\s+import\b",
  classify=lambda m: None if PQ_GROUP_RE.search((m.group(1) or "") + (m.group(2) or "")) else {})

# ---------------------------------------------------------------- Go
GO = {"go"}
GO_REF = "references/lang-go.md"
R("go.rsa-encrypt", GO, r"\b{pkg}\.(EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\s*\(",
  "high", "key-transport", "RSA", "RSA encryption", WHY_KT, FIX_KEM, GO_REF, go_pkg="crypto/rsa")
R("go.rsa-keygen", GO, r"\b{pkg}\.(GenerateKey|GenerateMultiPrimeKey)\s*\(", "medium", "key-generation", "RSA",
  "RSA key pair generated", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", GO_REF,
  go_pkg="crypto/rsa")
R("go.rsa-sign", GO, r"\b{pkg}\.(SignPSS|SignPKCS1v15)\s*\(", "medium", "signature", "RSA",
  "RSA signature", WHY_SIG, FIX_SIG, GO_REF, go_pkg="crypto/rsa")
R("go.ecdh", GO, r"\b{pkg}\.(P256|P384|P521|X25519)\s*\(\s*\)", "high", "key-agreement", "ECDH",
  "ECDH or X25519 key agreement", WHY_KA, FIX_KEM, GO_REF, go_pkg="crypto/ecdh",
  classify=lambda m: {"algorithm": "X25519" if m.group(1) == "X25519" else "ECDH"})
R("go.x25519", GO, r"\b{pkg}\.(X25519|ScalarMult|ScalarBaseMult)\s*\(", "high", "key-agreement", "X25519",
  "X25519 key agreement", WHY_KA, FIX_KEM, GO_REF, go_pkg="golang.org/x/crypto/curve25519")
R("go.nacl-box", GO, r"\b{pkg}\.(Seal|SealAnonymous|Open|OpenAnonymous|GenerateKey|Precompute)\s*\(", "high",
  "key-agreement", "X25519", "NaCl box (X25519 key agreement)", WHY_KA, FIX_KEM, GO_REF,
  go_pkg="golang.org/x/crypto/nacl/box")
R("go.ecdsa", GO, r"\b{pkg}\.(GenerateKey|Sign|SignASN1)\s*\(", "medium", "signature", "ECDSA",
  "ECDSA signature or key", WHY_SIG, FIX_SIG, GO_REF, go_pkg="crypto/ecdsa")
R("go.ed25519", GO, r"\b{pkg}\.(GenerateKey|Sign|NewKeyFromSeed)\s*\(", "medium", "signature", "Ed25519",
  "Ed25519 signature or key", WHY_SIG, FIX_SIG, GO_REF, go_pkg="crypto/ed25519")
R("go.dsa", GO, r"\b{pkg}\.(GenerateKey|GenerateParameters|Sign)\s*\(", "medium", "signature", "DSA",
  "DSA signature or key", WHY_SIG, FIX_SIG, GO_REF, go_pkg="crypto/dsa")
R("go.des", GO, r"\b{pkg}\.(NewCipher|NewTripleDESCipher)\s*\(", "low", "legacy-cipher", "3DES",
  "DES or 3DES cipher", WHY_LEGACY, FIX_LEGACY, GO_REF, go_pkg="crypto/des")
R("go.rc4", GO, r"\b{pkg}\.NewCipher\s*\(", "low", "legacy-cipher", "RC4",
  "RC4 cipher", WHY_LEGACY, FIX_LEGACY, GO_REF, go_pkg="crypto/rc4")
R("go.tls-max12", GO, r"\bMaxVersion\s*:\s*{pkg}\.Version(TLS12|TLS11|TLS10|SSL30)\b"
  r"|\.MaxVersion\s*=\s*{pkg}\.Version(TLS12|TLS11|TLS10|SSL30)\b",
  "high", "tls-config", "TLS", "TLS capped below 1.3", WHY_TLS_MAX,
  "Remove MaxVersion or set it to tls.VersionTLS13.", GO_REF, go_pkg="crypto/tls")
R("go.tls-curves-pin", GO, r"\bCurvePreferences\s*(?::|=)\s*\[\]{pkg}\.CurveID\s*\{([^}]*)\}",
  "high", "tls-config", "TLS", "TLS key exchange groups pinned", WHY_TLS_GROUPS,
  "Remove CurvePreferences to get the Go default, or put tls.X25519MLKEM768 first.", GO_REF,
  go_pkg="crypto/tls", classify=_no_pq(1))

# ---------------------------------------------------------------- Rust
RS = {"rust"}
RS_REF = "references/lang-rust.md"
R("rs.rsa-encrypt", RS, r"\bOaep::new(?:::<[^>]*>)?\s*\(|\bPkcs1v15Encrypt\b", "high", "key-transport", "RSA",
  "RSA encryption (rsa crate)", WHY_KT, FIX_KEM, RS_REF, requires=r"\buse\s+rsa\b|\brsa::")
R("rs.rsa-keygen", RS, r"\bRsaPrivateKey::new\s*\(", "medium", "key-generation", "RSA",
  "RSA key pair generated (rsa crate)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", RS_REF,
  requires=r"\buse\s+rsa\b|\brsa::")
R("rs.rsa-sign", RS, r"\b(?:(?:pkcs1v15|pss)::)?(?:Blinded)?SigningKey::<\w+>::(?:new|new_unprefixed|random)\s*\(", "medium", "signature", "RSA",
  "RSA signature (rsa crate)", WHY_SIG, FIX_SIG, RS_REF, requires=r"\brsa::(?:pkcs1v15|pss)\b")
R("rs.x25519", RS, r"\b(?:EphemeralSecret|StaticSecret|ReusableSecret)::(?:random|random_from_rng|new|from)\b",
  "high", "key-agreement", "X25519", "X25519 key agreement (x25519-dalek)", WHY_KA, FIX_KEM, RS_REF,
  requires=r"\bx25519_dalek\b")
R("rs.ecdh", RS, r"\b(?:p256|p384|p521|k256)::ecdh::(?:EphemeralSecret|SharedSecret|diffie_hellman)\b",
  "high", "key-agreement", "ECDH", "ECDH key agreement (RustCrypto)", WHY_KA, FIX_KEM, RS_REF)
R("rs.ring-agreement", RS, r"\b(?:ring::)?agreement::(X25519|ECDH_P256|ECDH_P384)\b",
  "high", "key-agreement", "ECDH", "ECDH or X25519 key agreement (ring or aws-lc-rs)", WHY_KA, FIX_KEM, RS_REF,
  requires=r"\bring::|\baws_lc_rs::|\buse\s+(?:ring|aws_lc_rs)\b",
  classify=lambda m: {"algorithm": "X25519" if m.group(1) == "X25519" else "ECDH"})
R("rs.ring-sign", RS, r"\b(?:signature::)?(RSA_PKCS1_SHA256|RSA_PKCS1_SHA384|RSA_PKCS1_SHA512|RSA_PSS_SHA256|RSA_PSS_SHA384|RSA_PSS_SHA512"
  r"|ECDSA_P256_SHA256_ASN1_SIGNING|ECDSA_P256_SHA256_FIXED_SIGNING|ECDSA_P384_SHA384_ASN1_SIGNING|ECDSA_P384_SHA384_FIXED_SIGNING)\b"
  r"|\bEd25519KeyPair::(?:generate_pkcs8|from_pkcs8|from_seed_unchecked)\b",
  "medium", "signature", "RSA", "Classical signature (ring)", WHY_SIG, FIX_SIG, RS_REF, requires=r"\bring::signature\b",
  classify=lambda m: {"algorithm": ("RSA" if (m.group(1) or "").startswith("RSA") else
                                    "ECDSA" if m.group(1) else "Ed25519")})
R("rs.ed25519-dalek", RS, r"\bSigningKey::(?:generate|from_bytes|from_keypair_bytes)\b", "medium", "signature", "Ed25519",
  "Ed25519 signing key (ed25519-dalek)", WHY_SIG, FIX_SIG, RS_REF, requires=r"\bed25519_dalek\b")
R("rs.ecdsa", RS, r"\b(?:p256|p384|k256)::ecdsa::SigningKey\b", "medium", "signature", "ECDSA",
  "ECDSA signing key", WHY_SIG, FIX_SIG, RS_REF)
R("rs.legacy-cipher", RS, r"\b(?:des::(?:Des|TdesEde3|TdesEde2)|rc4::Rc4|blowfish::Blowfish)\b", "low", "legacy-cipher", "3DES",
  "Legacy cipher", WHY_LEGACY, FIX_LEGACY, RS_REF)
R("rs.rustls-ring", RS, r"\bring::default_provider\s*\(", "high", "tls-config", "TLS",
  "rustls with the ring provider",
  "The ring crypto provider for rustls has no ML-KEM, so this configuration cannot offer X25519MLKEM768. "
  "Installed with CryptoProvider::install_default, it becomes the default for every rustls config in the process.",
  "Use the aws-lc-rs provider (the rustls default) on a current rustls 0.23.", RS_REF, requires=r"\brustls\b")
R("rs.rustls-tls12-only", RS, r"\.with_protocol_versions\s*\(\s*&\s*\[\s*&(?:rustls::)?version::TLS12\s*\]\s*\)",
  "high", "tls-config", "TLS", "rustls limited to TLS 1.2", WHY_TLS_MAX,
  "Include rustls::version::TLS13 or use the default protocol versions.", RS_REF)

# ---------------------------------------------------------------- JavaScript / TypeScript
JS = {"javascript"}
JS_REF = "references/lang-node.md"
NODE_CRYPTO = r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*)["'](?:node:)?crypto["']"""
WEBCRYPTO = r"\bsubtle\b|\bwebcrypto\b"

R("js.rsa-encrypt", JS, r"\b(publicEncrypt|privateDecrypt)\s*\(", "high", "key-transport", "RSA",
  "RSA encryption (node:crypto)", WHY_KT, FIX_KEM, JS_REF, requires=NODE_CRYPTO)
R("js.ecdh", JS, r"\b(createECDH|createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman)\s*\(|\bcrypto\.diffieHellman\s*\(",
  "high", "key-agreement", "ECDH", "ECDH or DH key agreement (node:crypto)", WHY_KA, FIX_KEM, JS_REF,
  requires=NODE_CRYPTO,
  classify=lambda m: {"algorithm": "ECDH" if m.group(1) == "createECDH" else "DH"})


def _node_keytype(m: "re.Match[str]") -> Optional[Dict[str, str]]:
    kind = m.group(2).lower()
    if kind in ("x25519", "x448", "dh"):
        return {"tier": "high", "category": "key-agreement", "algorithm": kind.upper() if kind == "dh" else kind.capitalize(),
                "title": "Key agreement key pair (%s)" % kind}
    if kind in ("ed25519", "ed448", "dsa"):
        return {"tier": "medium", "category": "signature", "algorithm": "Ed25519" if kind == "ed25519" else kind.upper() if kind == "dsa" else "Ed448",
                "title": "Signing key pair (%s)" % kind}
    return {"algorithm": "RSA" if kind.startswith("rsa") else "EC"}


R("js.keygen", JS, r"\b(generateKeyPair|generateKeyPairSync)\s*\(\s*[\"'](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dh|dsa)[\"']",
  "medium", "key-generation", "RSA", "Classical key pair generated (node:crypto)", WHY_KEYGEN,
  "Find how the key is used, then follow the matching fix.", JS_REF, requires=NODE_CRYPTO, classify=_node_keytype)
R("js.sign", JS, r"\b(createSign|crypto\.sign)\s*\(", "medium", "signature", "RSA",
  "Signature (node:crypto)", WHY_SIG + " The algorithm comes from the key.", FIX_SIG, JS_REF, requires=NODE_CRYPTO)


def _webcrypto(m: "re.Match[str]") -> Optional[Dict[str, str]]:
    name = m.group("alg")
    if name in ("ECDH", "X25519", "X448"):
        return {"tier": "high", "category": "key-agreement", "algorithm": name, "title": "WebCrypto %s key agreement" % name,
                "reason": WHY_KA, "fix": FIX_KEM}
    return {"algorithm": {"RSASSA-PKCS1-v1_5": "RSA", "RSA-PSS": "RSA"}.get(name, name),
            "title": "WebCrypto %s signature" % name}


R("js.webcrypto", JS,
  r"""\bname\s*:\s*(["'])(?P<alg>ECDH|X25519|X448|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519|Ed448)\1"""
  r"""|\bsubtle\.(?:generateKey|importKey|deriveBits|deriveKey|sign)\s*\((?:[^()]|\([^()]*\))*?(["'])(?P<alg2>X25519|X448|Ed25519|Ed448)\3""",
  "medium", "signature", "ECDSA", "WebCrypto classical algorithm", WHY_SIG, FIX_SIG, JS_REF, requires=WEBCRYPTO,
  classify=lambda m: _webcrypto(_Alg(m.group("alg") or m.group("alg2"))))
R("js.legacy-cipher", JS,
  r"""\bcreateCipheriv\s*\(\s*(["'])(des|des-ede|des-ede3|des-ede3-cbc|des-cbc|des-ecb|rc4|rc2|rc2-cbc|bf|bf-cbc|bf-ecb|blowfish|cast5-cbc|aes-128-ecb|aes-192-ecb|aes-256-ecb)\1""",
  "low", "legacy-cipher", "3DES", "Legacy cipher or ECB mode (node:crypto)", WHY_LEGACY, FIX_LEGACY, JS_REF,
  requires=NODE_CRYPTO, flags=re.I, classify=lambda m: {"algorithm": m.group(2).upper()})
R("js.tls-max12", JS,
  r"""\bmaxVersion\s*:\s*(["'])TLSv1(?:\.1|\.2)?\1|\bsecureProtocol\s*:\s*(["'])(?:TLSv1|TLSv1_1|TLSv1_2)_(?:client_|server_)?method\2""",
  "high", "tls-config", "TLS", "TLS capped below 1.3", WHY_TLS_MAX, "Remove maxVersion and secureProtocol.", JS_REF)
R("js.tls-ecdh-curve", JS, r"""\becdhCurve\s*:\s*(["'])([^"']+)\1""",
  "high", "tls-config", "TLS", "TLS key exchange groups pinned (ecdhCurve)", WHY_TLS_GROUPS,
  "Remove ecdhCurve (default is 'auto') or put X25519MLKEM768 first.", JS_REF,
  classify=lambda m: None if (m.group(2).strip().lower() == "auto" or PQ_GROUP_RE.search(m.group(2))) else {})
R("js.tweetnacl-box", JS, r"\bnacl\.box(?:\.keyPair|\.before|\.open)?\s*\(|\bnacl\.box\.keyPair\b", "high", "key-agreement", "X25519",
  "NaCl box (X25519 key agreement)", WHY_KA, FIX_KEM, JS_REF,
  requires=r"""["']tweetnacl["']""")
R("js.forge-rsa", JS, r"\bforge\.pki\.rsa\.generateKeyPair\s*\(", "medium", "key-generation", "RSA",
  "RSA key pair generated (node-forge)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", JS_REF)

# ---------------------------------------------------------------- Java / Kotlin
JAVA_REF = "references/lang-java.md"
R("java.rsa-cipher", JVM, r"""\bCipher\.getInstance\s*\(\s*"RSA(?:/[^"]*)?"\s*[,)]""", "high", "key-transport", "RSA",
  "RSA encryption (JCA Cipher)", WHY_KT, FIX_KEM, JAVA_REF)
R("java.key-agreement", JVM, r"""\bKeyAgreement\.getInstance\s*\(\s*"(ECDH|ECMQV|DH|DiffieHellman|XDH|X25519|X448)"\s*[,)]""",
  "high", "key-agreement", "ECDH", "Key agreement (JCA)", WHY_KA, FIX_KEM, JAVA_REF,
  classify=lambda m: {"algorithm": {"DiffieHellman": "DH", "XDH": "X25519", "ECMQV": "ECDH"}.get(m.group(1), m.group(1))})


def _jca_kpg(m: "re.Match[str]") -> Optional[Dict[str, str]]:
    a = m.group(1)
    if a in ("DH", "DiffieHellman", "XDH", "X25519", "X448"):
        return {"tier": "high", "category": "key-agreement", "algorithm": "DH" if a.startswith("D") else ("X448" if a == "X448" else "X25519"),
                "title": "Key agreement key pair (JCA %s)" % a, "reason": WHY_KA, "fix": FIX_KEM}
    if a in ("EdDSA", "Ed25519", "Ed448", "DSA", "RSASSA-PSS"):
        return {"tier": "medium", "category": "signature", "algorithm": {"EdDSA": "Ed25519", "RSASSA-PSS": "RSA"}.get(a, a),
                "title": "Signing key pair (JCA %s)" % a, "reason": WHY_SIG, "fix": FIX_SIG}
    return {"algorithm": "EC" if a == "EC" else "RSA"}


R("java.keygen", JVM, r"""\bKeyPairGenerator\.getInstance\s*\(\s*"(RSA|RSASSA-PSS|EC|DSA|DH|DiffieHellman|XDH|X25519|X448|EdDSA|Ed25519|Ed448)"\s*[,)]""",
  "medium", "key-generation", "RSA", "Classical key pair generated (JCA)", WHY_KEYGEN,
  "Find how the key is used, then follow the matching fix.", JAVA_REF, classify=_jca_kpg)
R("java.signature", JVM,
  r"""\bSignature\.getInstance\s*\(\s*"((?:SHA\d*|SHA3-\d+|NONE|MD5)with(?:RSA|ECDSA|DSA|RSA/PSS|PLAIN-ECDSA|ECDSAinP1363Format)|RSASSA-PSS|EdDSA|Ed25519|Ed448)"\s*[,)]""",
  "medium", "signature", "RSA", "Classical signature (JCA)", WHY_SIG, FIX_SIG, JAVA_REF,
  classify=lambda m: {"algorithm": ("ECDSA" if "ECDSA" in m.group(1) else "DSA" if m.group(1).endswith("withDSA")
                                    else "Ed25519" if m.group(1) in ("EdDSA", "Ed25519") else "Ed448" if m.group(1) == "Ed448" else "RSA")})
R("java.legacy-cipher", JVM,
  r"""\bCipher\.getInstance\s*\(\s*"(?:(DES|DESede|TripleDES|RC4|ARCFOUR|RC2|Blowfish)(?:/[^"]*)?|(AES(?:_\d+)?)(?:/ECB(?:/[^"]*)?)?)"\s*[,)]""",
  "low", "legacy-cipher", "3DES", "Legacy cipher or ECB mode (JCA)", WHY_LEGACY + " Note: plain \"AES\" means AES/ECB in the JDK.",
  FIX_LEGACY, JAVA_REF, classify=lambda m: {"algorithm": "AES-ECB" if m.group(2) else m.group(1).upper()})
R("java.tls-protocols", JVM,
  r"""\bsetEnabledProtocols\s*\(\s*(?:new\s+String\s*\[\s*\]\s*\{([^}]*)\}|arrayOf\s*\(([^)]*)\))""",
  "high", "tls-config", "TLS", "TLS protocols restricted below 1.3", WHY_TLS_MAX,
  "Include \"TLSv1.3\" in the enabled protocols.", JAVA_REF,
  classify=lambda m: None if "TLSv1.3" in ((m.group(1) or "") + (m.group(2) or "")) else {})
R("java.named-groups", JVM,
  r"""\bsetNamedGroups\s*\(\s*(?:new\s+String\s*\[\s*\]\s*\{([^}]*)\}|arrayOf\s*\(([^)]*)\))"""
  r"""|\bsetProperty\s*\(\s*"jdk\.tls\.namedGroups"\s*,\s*"([^"]*)\"""",
  "high", "tls-config", "TLS", "TLS named groups pinned", WHY_TLS_GROUPS,
  "Remove the override, or include X25519MLKEM768 first on a JDK that supports it.", JAVA_REF,
  classify=lambda m: None if PQ_GROUP_RE.search((m.group(1) or "") + (m.group(2) or "") + (m.group(3) or "")) else {})
R("java.bc-lowlevel", JVM,
  r"\bnew\s+(OAEPEncoding|PKCS1Encoding|RSAEngine|ECDHBasicAgreement|ECDHCBasicAgreement|X25519Agreement|X448Agreement|DHBasicAgreement)\s*\(",
  "high", "key-transport", "RSA", "Classical key transport or agreement (Bouncy Castle)", WHY_KT, FIX_KEM, JAVA_REF,
  classify=lambda m: (None if m.group(1) == "RSAEngine" else
                      {"category": "key-agreement", "algorithm": "ECDH" if m.group(1).startswith("ECDH") else
                       "X25519" if m.group(1).startswith("X25519") else "X448" if m.group(1).startswith("X448") else "DH",
                       "reason": WHY_KA} if "Agreement" in m.group(1) else {}))
R("java.bc-signer", JVM, r"\bnew\s+(ECDSASigner|Ed25519Signer|Ed448Signer|RSADigestSigner|PSSSigner|DSASigner)\s*\(",
  "medium", "signature", "ECDSA", "Classical signature (Bouncy Castle)", WHY_SIG, FIX_SIG, JAVA_REF,
  classify=lambda m: {"algorithm": {"ECDSASigner": "ECDSA", "Ed25519Signer": "Ed25519", "Ed448Signer": "Ed448",
                                    "DSASigner": "DSA"}.get(m.group(1), "RSA")})

# ---------------------------------------------------------------- C#
CS = {"csharp"}
CS_REF = "references/lang-dotnet.md"
R("cs.rsa-encrypt", CS, r"\bRSAEncryptionPadding\.(?:OaepSHA\d+|OaepSHA3_\d+|Pkcs1|CreateOaep)\b|\bnew\s+RSA(?:OAEP|PKCS1)KeyExchangeFormatter\s*\(",
  "high", "key-transport", "RSA", "RSA encryption (.NET)", WHY_KT, FIX_KEM, CS_REF)
R("cs.rsa-encrypt-legacy", CS, r"\.Encrypt\s*\([^;()]*,\s*(?:true|false)\s*\)", "high", "key-transport", "RSA",
  "RSA encryption (RSACryptoServiceProvider)", WHY_KT, FIX_KEM, CS_REF, requires=r"\bRSACryptoServiceProvider\b")
R("cs.ecdh", CS, r"\bECDiffieHellman(?:Cng|OpenSsl)?\.Create\s*\(|\bnew\s+ECDiffieHellman(?:Cng|OpenSsl)\s*\(",
  "high", "key-agreement", "ECDH", "ECDH key agreement (.NET)", WHY_KA, FIX_KEM, CS_REF)
R("cs.rsa-keygen", CS, r"\bRSA\.Create\s*\(|\bnew\s+(?:RSACryptoServiceProvider|RSACng|RSAOpenSsl)\s*\(",
  "medium", "key-generation", "RSA", "RSA key (.NET)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", CS_REF)
R("cs.rsa-sign", CS, r"\bRSASignaturePadding\.(?:Pkcs1|Pss)\b", "medium", "signature", "RSA",
  "RSA signature (.NET)", WHY_SIG, FIX_SIG, CS_REF)
R("cs.ecdsa", CS, r"\bECDsa(?:Cng|OpenSsl)?\.Create\s*\(|\bnew\s+ECDsa(?:Cng|OpenSsl)\s*\(", "medium", "signature", "ECDSA",
  "ECDSA signature (.NET)", WHY_SIG, FIX_SIG, CS_REF)
R("cs.dsa", CS, r"\bDSA\.Create\s*\(|\bnew\s+DSACryptoServiceProvider\s*\(", "medium", "signature", "DSA",
  "DSA signature (.NET)", WHY_SIG, FIX_SIG, CS_REF)
R("cs.legacy-cipher", CS, r"\b(TripleDES|DES|RC2)\.Create\s*\(|\bnew\s+(TripleDES|DES|RC2)CryptoServiceProvider\s*\(|\bCipherMode\.ECB\b",
  "low", "legacy-cipher", "3DES", "Legacy cipher or ECB mode (.NET)", WHY_LEGACY, FIX_LEGACY, CS_REF,
  classify=lambda m: {"algorithm": (m.group(1) or m.group(2) or "AES-ECB").upper().replace("TRIPLEDES", "3DES")})
R("cs.tls-max12", CS,
  r"\b(?:SslProtocols|EnabledSslProtocols)\s*=\s*([^;,}]+)|\bSecurityProtocol\s*=\s*([^;]+);",
  "high", "tls-config", "TLS", "TLS restricted below 1.3", WHY_TLS_MAX,
  "Let the OS choose (SslProtocols.None) or include Tls13.", CS_REF,
  classify=lambda m: (None if ("Tls13" in (m.group(1) or m.group(2) or "") or
                               not re.search(r"\b(?:SslProtocols|SecurityProtocolType)\.(?:Tls12|Tls11|Tls|Ssl3)\b", m.group(1) or m.group(2) or ""))
                      else {}))

# ---------------------------------------------------------------- PHP
PHP = {"php"}
PHP_REF = "references/lang-php-ruby.md"
R("php.rsa-encrypt", PHP, r"\bopenssl_(public_encrypt|private_decrypt|seal|open)\s*\(", "high", "key-transport", "RSA",
  "RSA encryption or envelope (openssl)", WHY_KT, FIX_KEM, PHP_REF)
R("php.rsa-private-encrypt", PHP, r"\bopenssl_(private_encrypt|public_decrypt)\s*\(", "medium", "signature", "RSA",
  "Raw RSA private key operation (openssl)", WHY_SIG, FIX_SIG, PHP_REF)
R("php.keygen", PHP, r"\bopenssl_pkey_new\s*\(", "medium", "key-generation", "RSA",
  "Classical key pair generated (openssl)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", PHP_REF)
R("php.dh", PHP, r"\bopenssl_(dh_compute_key|pkey_derive)\s*\(", "high", "key-agreement", "DH",
  "Diffie-Hellman key agreement (openssl)", WHY_KA, FIX_KEM, PHP_REF)
R("php.sign", PHP, r"\bopenssl_sign\s*\(", "medium", "signature", "RSA",
  "Signature (openssl)", WHY_SIG, FIX_SIG, PHP_REF)
R("php.sodium-kx", PHP, r"\bsodium_crypto_(box|box_seal|box_keypair|box_seed_keypair|kx_keypair|kx_client_session_keys|kx_server_session_keys|scalarmult|scalarmult_base)\s*\(",
  "high", "key-agreement", "X25519", "X25519 key agreement (sodium)", WHY_KA, FIX_KEM, PHP_REF)
R("php.sodium-sign", PHP, r"\bsodium_crypto_sign(?:_detached|_keypair|_seed_keypair)?\s*\(", "medium", "signature", "Ed25519",
  "Ed25519 signature (sodium)", WHY_SIG, FIX_SIG, PHP_REF)
R("php.legacy-cipher", PHP,
  r"""\bopenssl_(?:encrypt|decrypt)\s*\([^,]*,\s*(["'])(des|des-cbc|des-ecb|des-ede|des-ede3|des-ede3-cbc|bf|bf-cbc|bf-ecb|rc4|rc2|rc2-cbc|cast5-cbc|aes-128-ecb|aes-192-ecb|aes-256-ecb)\1|\bmcrypt_\w+\s*\(""",
  "low", "legacy-cipher", "3DES", "Legacy cipher, ECB mode or mcrypt", WHY_LEGACY, FIX_LEGACY, PHP_REF, flags=re.I,
  classify=lambda m: {"algorithm": (m.group(2) or "mcrypt").upper()})
R("php.tls-max12", PHP,
  r"""["']crypto_method["']\s*=>\s*STREAM_CRYPTO_METHOD_TLSv1_[012]_(?:CLIENT|SERVER)\s*[,\])]|\bCURL_SSLVERSION_MAX_TLSv1_[012]\b""",
  "high", "tls-config", "TLS", "TLS restricted below 1.3", WHY_TLS_MAX, "Allow TLS 1.3 (for example STREAM_CRYPTO_METHOD_TLS_CLIENT).", PHP_REF)
R("php.phpseclib", PHP, r"\b(RSA|EC|DSA)::createKey\s*\(", "medium", "key-generation", "RSA",
  "Classical key pair generated (phpseclib)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", PHP_REF,
  requires=r"phpseclib", classify=lambda m: {"algorithm": m.group(1)})
R("php.phpseclib-oaep", PHP, r"\bRSA::ENCRYPTION_(?:OAEP|PKCS1)\b", "high", "key-transport", "RSA",
  "RSA encryption (phpseclib)", WHY_KT, FIX_KEM, PHP_REF, requires=r"phpseclib")

# ---------------------------------------------------------------- Ruby
RB = {"ruby"}
RB_REF = "references/lang-php-ruby.md"
R("rb.rsa-encrypt", RB, r"\.(public_encrypt|private_decrypt)\s*[\(\s]", "high", "key-transport", "RSA",
  "RSA encryption (OpenSSL::PKey)", WHY_KT, FIX_KEM, RB_REF, requires=r"\bOpenSSL::PKey::RSA\b")
R("rb.rsa-key", RB, r"\bOpenSSL::PKey::RSA\.(?:new|generate)\b", "medium", "key-generation", "RSA",
  "RSA key (OpenSSL::PKey)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", RB_REF)
R("rb.ec-key", RB, r"\bOpenSSL::PKey::EC\.(?:new|generate)\b", "medium", "key-generation", "EC",
  "Elliptic curve key (OpenSSL::PKey)", WHY_KEYGEN, "Find how the key is used, then follow the matching fix.", RB_REF)
R("rb.dh", RB, r"\bOpenSSL::PKey::DH\.(?:new|generate)\b|\.dh_compute_key\s*[\(\s]|\.derive\s*\(", "high", "key-agreement", "DH",
  "Diffie-Hellman or ECDH key agreement (OpenSSL::PKey)", WHY_KA, FIX_KEM, RB_REF, requires=r"\bOpenSSL::PKey\b")
R("rb.legacy-cipher", RB,
  r"""\bOpenSSL::Cipher\.new\s*\(\s*(["'])(des|des-cbc|des-ecb|des3|des-ede|des-ede3|des-ede3-cbc|rc4|rc2|rc2-cbc|bf|bf-cbc|bf-ecb|cast5-cbc|aes-128-ecb|aes-192-ecb|aes-256-ecb)\1|\bOpenSSL::Cipher::(DES|RC4|BF|RC2)\b""",
  "low", "legacy-cipher", "3DES", "Legacy cipher or ECB mode (OpenSSL::Cipher)", WHY_LEGACY, FIX_LEGACY, RB_REF, flags=re.I,
  classify=lambda m: {"algorithm": (m.group(2) or m.group(3)).upper()})
R("rb.tls-max12", RB, r"\.max_version\s*=\s*(?:OpenSSL::SSL::(?:TLS1_2|TLS1_1|TLS1)_VERSION|:TLS1_2|:TLS1_1|:TLS1)\b",
  "high", "tls-config", "TLS", "TLS capped below 1.3", WHY_TLS_MAX, "Remove max_version or set it to TLS1_3.", RB_REF)
R("rb.rbnacl-box", RB, r"\bRbNaCl::(?:Box|SimpleBox\.from_keypair|PrivateKey\.generate)\b", "high", "key-agreement", "X25519",
  "X25519 box (RbNaCl)", WHY_KA, FIX_KEM, RB_REF)
R("rb.rbnacl-sign", RB, r"\bRbNaCl::SigningKey\b", "medium", "signature", "Ed25519",
  "Ed25519 signature (RbNaCl)", WHY_SIG, FIX_SIG, RB_REF)

# ---------------------------------------------------------------- any language
ANY_REF = "references/signatures.md"
JOSE_CTX = r"(?i)jwt|jose|jws|jwe|jwk|json\s*web"
JOSE_ALG = r"(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA"
R("any.jose-sig", ALL_CODE,
  # Only where the literal is used as an algorithm: an alg/algorithm key or
  # argument, an alg header comparison, or a JWT encode/sign call. A bare list
  # of algorithm names (for example in code that analyses tokens) is not a use.
  r"""\b(?:alg|algorithm|algorithms|signingAlgorithm|signing_algorithm)\b["']?\s*(?:=>|[:=])\s*[\[({]?\s*(["'])(?:%s)\1"""
  r"""|["']alg["']\s*[\])]?\s*[!=]==?\s*(["'])(?:%s)\2"""
  r"""|\b(?:JWT|jwt|jws|JWS|jwk|JWK)(?:::|\.)(?:encode|sign|construct)\s*\((?:[^()]|\([^()]*\))*?(["'])(?:%s)\3"""
  r"""|\bSigningMethod(?:RS|PS|ES)(?:256|384|512)\b|\bSigningMethodEdDSA\b"""
  r"""|\b(?:SignatureAlgorithm|SIG)\.(?:RS|PS|ES)(?:256|384|512)\b|\bSecurityAlgorithms\.(?:RsaSha|EcdsaSha|RsaSsaPssSha)\d{3}\b"""
  % (JOSE_ALG, JOSE_ALG, JOSE_ALG),
  "medium", "signature", "RSA", "JWT or JOSE classical signature algorithm", WHY_SIG,
  "Keep it for now; track ML-DSA for JOSE in the plan.", ANY_REF, requires=JOSE_CTX,
  classify=lambda m: {"algorithm": _jose_family(m.group(0))})


def _jose_family(text: str) -> str:
    a = re.search(r"(RS|PS|ES)(?:256|384|512)|EdDSA|RsaSha|EcdsaSha|RsaSsaPss", text)
    if not a:
        return "RSA"
    t = a.group(0)
    return "ECDSA" if t.startswith(("ES", "Ecdsa")) else "EdDSA" if t == "EdDSA" else "RSA"


R("any.jose-kt", ALL_CODE, r"""(["'])(RSA-OAEP(?:-256|-384|-512)?|RSA1_5|ECDH-ES(?:\+A(?:128|192|256)KW)?)\1""",
  "high", "key-transport", "RSA", "Classical key transport or agreement (JWE or WebCrypto)", WHY_KT, FIX_KEM, ANY_REF,
  classify=lambda m: {"algorithm": "ECDH" if m.group(2).startswith("ECDH") else "RSA",
                      "category": "key-agreement" if m.group(2).startswith("ECDH") else "key-transport"})
R("any.kyber-draft", ALL_CODE, r"\b(X25519Kyber768Draft00|X25519Kyber768|x25519_kyber768|X25519Kyber512Draft00)\b", "low",
  "obsolete-pq", "Kyber draft", "Pre-standard hybrid group (Kyber draft)",
  "This is the draft Kyber hybrid that predates the ML-KEM standard. Clients and servers are dropping it.",
  "Replace it with X25519MLKEM768.", "references/tls-servers.md", in_strings=True)
R("any.pq-present", ALL_CODE,
  r"\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(?:512|768|1024)|ML_?KEM_?(?:512|768|1024)|MLDSA(?:44|65|87)|ML_?DSA_?(?:44|65|87)"
  r"|MLKem\d*|MLDsa\d*|SlhDsa\w*|CompositeMLDsa|SLH_?DSA\w*)\b"
  r"""|(["'])(ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA-[\w-]+|ML-KEM|ML-DSA)\2""",
  "info", "pq-present", "ML-KEM", "Post-quantum algorithm referenced",
  "Already uses a post-quantum algorithm. Listed for the inventory.", "Nothing to do; check it is hybrid where it protects data in transit.",
  "references/signatures.md", in_strings=True,
  classify=lambda m: {"algorithm": _pq_name(m.group(1) or m.group(3))})


def _pq_name(s: str) -> str:
    u = s.upper().replace("_", "").replace("-", "")
    if "X25519MLKEM768" in u:
        return "X25519MLKEM768"
    if "SECP256R1MLKEM768" in u:
        return "SecP256r1MLKEM768"
    if "SECP384R1MLKEM1024" in u:
        return "SecP384r1MLKEM1024"
    for fam, label in (("MLKEM", "ML-KEM"), ("MLDSA", "ML-DSA"), ("SLHDSA", "SLH-DSA")):
        if fam in u:
            rest = re.search(fam + r"(\d+)", u)
            return label + ("-" + rest.group(1) if rest and fam != "SLHDSA" else "")
    return s


class _Alg:
    """Tiny adapter so _webcrypto can read the algorithm name with .group('alg')."""

    def __init__(self, name: str) -> None:
        self.name = name

    def group(self, _key: str) -> str:
        return self.name


def rules_for(lang: str) -> List[Rule]:
    return [r for r in RULES if lang in r.langs]


def rule_index() -> Dict[str, Rule]:
    return {r.id: r for r in RULES}


ALGORITHM_FAMILY = {
    "RSA": "RSA", "EC": "EC", "ECDH": "EC", "ECDSA": "EC", "DH": "DH", "DSA": "DSA",
    "X25519": "X25519", "X448": "X448", "Ed25519": "Ed25519", "Ed448": "Ed448", "EdDSA": "Ed25519",
}


def family(algorithm: str) -> str:
    return ALGORITHM_FAMILY.get(algorithm, algorithm)


def go_imports(text: str) -> Dict[str, str]:
    """Map Go import path -> local name used in the file."""
    out: Dict[str, str] = {}
    specs: List[Tuple[str, str]] = []
    for m in re.finditer(r"\bimport\s*\((.*?)\)", text, re.S):
        for line in m.group(1).splitlines():
            sm = re.match(r'\s*(\w+|\.|_)?\s*"([^"]+)"', line)
            if sm:
                specs.append((sm.group(1) or "", sm.group(2)))
    for m in re.finditer(r'\bimport\s+(\w+|\.|_)?\s*"([^"]+)"', text):
        specs.append((m.group(1) or "", m.group(2)))
    for alias, path in specs:
        if alias in ("_",):
            continue
        name = alias
        if not name:
            parts = path.split("/")
            name = parts[-1]
            if re.fullmatch(r"v\d+", name) and len(parts) > 1:
                name = parts[-2]
        out[path] = name
    return out
