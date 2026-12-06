import { generateKeyPair } from 'crypto';

generateKeyPair('rsa', { modulusLength: 3072 }, (err, pub, priv) => {}); // pq-expect: js.keygen=medium
