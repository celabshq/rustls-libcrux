//! X25519MLKEM768 against rustls' aws-lc-rs provider.

use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
use rustls_libcrux_provider::kx_group::X25519MLKEM768;

fn agree(client: &dyn SupportedKxGroup, server: &dyn SupportedKxGroup) {
    let c = client.start().unwrap();
    let s = server.start_and_complete(c.pub_key()).unwrap();
    let secret = c.complete(&s.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), s.secret.secret_bytes());
}

#[test]
fn agrees_with_aws_lc_rs_in_both_roles() {
    let aws = aws_lc_rs::kx_group::X25519MLKEM768;
    for _ in 0..25 {
        agree(X25519MLKEM768, aws);
        agree(aws, X25519MLKEM768);
    }
}

#[test]
fn rejects_invalid_encapsulation_key() {
    let mut share = X25519MLKEM768.start().unwrap().pub_key().to_vec();
    // First coefficient 0xfff, at or above q = 3329.
    share[..2].copy_from_slice(&[0xff, 0xff]);
    assert!(X25519MLKEM768.start_and_complete(&share).is_err());
}
