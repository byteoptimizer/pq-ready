use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

fn wrap<'a>(key: &'a RsaPublicKey, data: &[u8]) -> Vec<u8> {
    let quote = '"';
    let padding = Oaep::new::<Sha256>(); // pq-expect: rs.rsa-encrypt=high
    let _ = quote;
    key.encrypt(&mut OsRng, padding, data).unwrap()
}

fn keygen() -> RsaPrivateKey {
    // Superseded by the encryption use above.
    RsaPrivateKey::new(&mut OsRng, 3072).unwrap()
}
