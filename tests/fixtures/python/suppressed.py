from cryptography.hazmat.primitives.asymmetric import ec

# pq-ready: ignore[py.ecdh] interop with a hardware token that only does P-256
shared = mine.exchange(ec.ECDH(), peer)  # pq-expect: py.ecdh=high
other = mine.exchange(ec.ECDH(), peer2)  # pq-ready: ignore[py.ecdh]  # pq-expect: py.ecdh=high
third = mine.exchange(ec.ECDH(), peer3)  # pq-ready: ignore this one  # pq-expect: py.ecdh=high
