use ring::agreement;
use x25519_dalek::{EphemeralSecret, PublicKey};

fn agree() {
    let secret = EphemeralSecret::random_from_rng(rand_core::OsRng); // pq-expect: rs.x25519=high
    let public = PublicKey::from(&secret);
    let rng = ring::rand::SystemRandom::new();
    let mine = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap(); // pq-expect: rs.ring-agreement=high
    let _ = (public, mine);
}
