// A local variable called ring and an agreement module from another crate:
// no ring or aws-lc-rs import, so nothing to report.
mod agreement {
    pub const X25519: u8 = 1;
}

fn f() {
    let ring = std::collections::VecDeque::<u8>::new();
    let _ = (ring, agreement::X25519);
}
