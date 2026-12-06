from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding

sig1 = ec_key.sign(data, ec.ECDSA(hashes.SHA256()))  # pq-expect: py.ecdsa=medium
sig2 = rsa_key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())  # pq-expect: py.rsa-pss=medium
ed = ed25519.Ed25519PrivateKey.generate()  # pq-expect: py.eddsa=medium
d = dsa.generate_private_key(key_size=2048)  # pq-expect: py.dsa=medium
