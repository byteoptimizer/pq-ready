const tls = require('tls');

const a = tls.createServer({ maxVersion: 'TLSv1.2', key, cert }); // pq-expect: js.tls-max12=high
const b = tls.createServer({ ecdhCurve: 'P-256:P-384', key, cert }); // pq-expect: js.tls-ecdh-curve=high
const c = tls.createServer({ ecdhCurve: 'auto', key, cert });
const d = tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519', key, cert }); // pq-expect: any.pq-present=info
const e = tls.createServer({ minVersion: 'TLSv1.2', key, cert });
