use des::TdesEde3; // pq-expect: rs.legacy-cipher=low
use p256::ecdh::EphemeralSecret; // pq-expect: rs.ecdh=high
use p256::ecdsa::SigningKey; // pq-expect: rs.ecdsa=medium

#[cfg(test)]
fn test_helper() -> u8 {
    1
}

fn agree() {
    let secret = EphemeralSecret::random(&mut rand_core::OsRng);
    let signer = SigningKey::random(&mut rand_core::OsRng);
    let rng = ring::rand::SystemRandom::new();
    let mine = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng); // pq-expect: rs.ring-agreement=high
    let _ = (secret, signer, mine, TdesEde3::new);
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let s = "}";
        let k = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng()); // pq-expect: rs.ring-agreement=low
    }
}

fn after_tests() {
    let k = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng()); // pq-expect: rs.ring-agreement=high
}
