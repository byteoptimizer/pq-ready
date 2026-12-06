use std::sync::Arc;

fn client() {
    let provider = rustls::crypto::ring::default_provider(); // pq-expect: rs.rustls-ring=high
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12]) // pq-expect: rs.rustls-tls12-only=high
        .unwrap();
    let ok = rustls::ClientConfig::builder()
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12]);
    let _ = (cfg, ok);
}
