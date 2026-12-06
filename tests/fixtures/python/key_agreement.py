from cryptography.hazmat.primitives.asymmetric import dh, ec, x25519

mine = ec.generate_private_key(ec.SECP384R1())
shared = mine.exchange(ec.ECDH(), peer_public_key)  # pq-expect: py.ecdh=high
eph = x25519.X25519PrivateKey.generate()  # pq-expect: py.x25519=high
params = dh.generate_parameters(generator=2, key_size=2048)  # pq-expect: py.dh=high
