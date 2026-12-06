from Crypto.Cipher import AES, DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA

key = RSA.import_key(pem)
cipher = PKCS1_OAEP.new(key)  # pq-expect: py.pycryptodome-rsa-encrypt=high
legacy = DES3.new(k, DES3.MODE_CBC, iv)  # pq-expect: py.pycryptodome-legacy=low
ecb = AES.new(k, AES.MODE_ECB)  # pq-expect: py.pycryptodome-ecb=low
gcm = AES.new(k, AES.MODE_GCM)
