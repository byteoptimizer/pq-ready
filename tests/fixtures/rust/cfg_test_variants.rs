use ring::{rand, signature::{self, KeyPair}, agreement};

fn prod() {
    let k = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rand::SystemRandom::new()); // pq-expect: rs.ring-agreement=high
}

#[cfg(all(test, feature = "slow"))]
mod slow_tests {
    fn t() {
        assert_eq!(Some('}'), None);
        let k = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng()); // pq-expect: rs.ring-agreement=low
    }
}

#[cfg(test)]
fn helper() {
    let r = r#"{ "a": "}" }"#;
    let k = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P384, &rng()); // pq-expect: rs.ring-agreement=low
}

#[cfg(not(test))]
fn release_only() {
    let k = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng()); // pq-expect: rs.ring-agreement=high
}
