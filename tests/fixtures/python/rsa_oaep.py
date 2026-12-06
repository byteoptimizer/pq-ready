from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# The key generation below is not reported on its own: the OAEP use in this
# file already says how the RSA key is used.
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
wrapped = key.public_key().encrypt(
    b"data key",
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),  # pq-expect: py.rsa-oaep=high
)
