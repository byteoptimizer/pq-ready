"""Docstring that talks about rsa.generate_private_key(), padding.OAEP( and
ec.ECDH() as prose. Docstrings are not code."""
import hashlib
import hmac

# rsa.generate_private_key(public_exponent=65537, key_size=2048) in a comment
rsa = None  # a local variable that happens to be called rsa
cfg = padding.OAEP(None)  # not pyca: no cryptography import in this file
message = "We still use RSA-2048 and ECDSA keys"  # prose in a string
digest = hashlib.sha256(b"x").hexdigest()
mac = hmac.new(b"k", b"m", hashlib.sha256)
settings = {"algorithm": "AES-256-GCM", "padding": "OAEP"}
router = "KyberSwap"
DSA = "Digital Services Act"


def encrypt_file(path):
    """Encrypts with the platform KMS. ssl.PROTOCOL_TLSv1_2 is mentioned here only."""
    return path


class ECDHSettings:
    def set_ecdh_curve(self, name):
        self.name = name
