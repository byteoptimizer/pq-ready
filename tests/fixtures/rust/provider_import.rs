use tokio_rustls::rustls::crypto::{CryptoProvider, ring};

fn init() {
    let _ = CryptoProvider::install_default(ring::default_provider()); // pq-expect: rs.rustls-ring=high
}
