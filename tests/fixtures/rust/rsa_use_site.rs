use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use rsa::pkcs1v15::SigningKey;
use sha2::Sha256;

fn wrap(key: &RsaPublicKey, data: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    key.encrypt(&mut rng, Pkcs1v15Encrypt, data).unwrap() // pq-expect: rs.rsa-encrypt=high
}

fn signer(k: rsa::RsaPrivateKey) -> SigningKey<Sha256> {
    SigningKey::<Sha256>::new(k) // pq-expect: rs.rsa-sign=medium
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let ct = key().encrypt(&mut rng(), Pkcs1v15Encrypt, b"x"); // pq-expect: rs.rsa-encrypt=low
    }
}
