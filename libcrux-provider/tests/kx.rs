//! X25519MLKEM768 and secp384r1 against rustls' aws-lc-rs provider, and the X25519
//! component of the hybrid.

use rustls::crypto::{aws_lc_rs, SupportedKxGroup};
use rustls::NamedGroup;
use rustls_libcrux_provider::kx_group::{SECP384R1, X25519MLKEM768};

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
fn secp384r1_agrees_with_aws_lc_rs_in_both_roles() {
    let aws = aws_lc_rs::kx_group::SECP384R1;
    for _ in 0..25 {
        agree(SECP384R1, aws);
        agree(aws, SECP384R1);
    }
}

#[test]
fn rejects_invalid_encapsulation_key() {
    let mut share = X25519MLKEM768.start().unwrap().pub_key().to_vec();
    // First coefficient 0xfff, at or above q = 3329.
    share[..2].copy_from_slice(&[0xff, 0xff]);
    assert!(X25519MLKEM768.start_and_complete(&share).is_err());
}

#[test]
fn hybrid_component_completes_with_plain_x25519() {
    let c = X25519MLKEM768.start().unwrap();
    let (group, share) = c.hybrid_component().unwrap();
    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(share, &c.pub_key()[1184..]);
    let s = aws_lc_rs::kx_group::X25519
        .start_and_complete(share)
        .unwrap();
    let secret = c.complete_hybrid_component(&s.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), s.secret.secret_bytes());
}
