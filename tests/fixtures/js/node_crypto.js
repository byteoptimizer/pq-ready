const crypto = require('node:crypto');

const wrapped = crypto.publicEncrypt({ key: pub, oaepHash: 'sha256' }, dataKey); // pq-expect: js.rsa-encrypt=high
const ecdh = crypto.createECDH('prime256v1'); // pq-expect: js.ecdh=high
const kx = crypto.generateKeyPairSync('x25519'); // pq-expect: js.keygen=high
const signer = crypto.generateKeyPairSync('ed25519'); // pq-expect: js.keygen=medium
const old = crypto.createCipheriv('des-ede3-cbc', key, iv); // pq-expect: js.legacy-cipher=low
const good = crypto.createCipheriv('aes-256-gcm', key, iv);
const url = "http://example.com/a//b"; const after = crypto.createECDH('secp384r1'); // pq-expect: js.ecdh=high
