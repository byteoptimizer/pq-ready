use ed25519_dalek::SigningKey;
use ring::signature;

fn sign() {
    let k = SigningKey::generate(&mut rand::rngs::OsRng); // pq-expect: rs.ed25519-dalek=medium
    let kp = signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, doc, &rng); // pq-expect: rs.ring-sign=medium
    let _ = (k, kp);
}
