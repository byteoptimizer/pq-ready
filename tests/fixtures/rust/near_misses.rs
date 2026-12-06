// Oaep::new::<Sha256>() in a comment, and no rsa crate in this file.
struct Oaep;
impl Oaep {
    fn new() -> Self { Oaep }
}

fn lifetimes<'a, 'b>(x: &'a str, y: &'b str) -> &'a str {
    let c = 'x';
    let raw = r#"EphemeralSecret::random_from_rng and "quotes""#;
    let _ = (y, c, raw, Oaep::new());
    /* RsaPrivateKey::new(&mut rng, 2048) */
    x
}
