# Same module name as the RSA encryption padding, but imported from
# Crypto.Signature: this is a signature, not key transport.
from Crypto.Hash import SHA256
from Crypto.Signature import PKCS1_v1_5

signer = PKCS1_v1_5.new(private_key)  # pq-expect: py.pycryptodome-sign=medium
signature = signer.sign(SHA256.new(b"payload"))
