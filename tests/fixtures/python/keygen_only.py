from cryptography.hazmat.primitives.asymmetric import rsa, ec


def make_keys():
    a = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pq-expect: py.rsa-keygen=medium
    b = ec.generate_private_key(ec.SECP256R1())  # pq-expect: py.ec-keygen=medium
    return a, b
