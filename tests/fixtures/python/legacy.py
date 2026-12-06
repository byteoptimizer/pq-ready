from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

c1 = Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # pq-expect: py.legacy-cipher=low
c2 = Cipher(algorithms.AES(key), modes.ECB())  # pq-expect: py.ecb=low
c3 = Cipher(algorithms.AES(key), modes.GCM(iv))
