use alloc::boxed::Box;
use alloc::string::String;

use libcrux::algorithms::curve25519;

use libcrux_traits::ecdh::owned::EcdhOwned;
use rand::TryRng as _;
use rustls::crypto::{self, SupportedKxGroup as _};
use rustls::PeerMisbehaved;

use crate::pq::X25519MlKem768;

pub struct X25519KeyExchange {
    priv_key: [u8; 32],
    pub_key: [u8; 32],
}

impl crypto::ActiveKeyExchange for X25519KeyExchange {
    fn complete(
        self: Box<X25519KeyExchange>,
        peer: &[u8],
    ) -> Result<crypto::SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer
            .try_into()
            .map_err(|_| rustls::Error::General(String::from("ecdh derive error")))?;
        let shared_secret = curve25519::X25519::derive_ecdh(&peer, &self.priv_key)
            .map_err(|_| rustls::Error::General(String::from("ecdh derive error")))?;

        Ok(crypto::SharedSecret::from(&shared_secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key[..]
    }

    fn group(&self) -> rustls::NamedGroup {
        X25519.name()
    }
}

pub const ALL_KX_GROUPS: &[&dyn crypto::SupportedKxGroup] = &[
    &X25519MlKem768 as &dyn crypto::SupportedKxGroup,
    &X25519 as &dyn crypto::SupportedKxGroup,
    &Secp384r1 as &dyn crypto::SupportedKxGroup,
];

#[derive(Debug)]
pub struct X25519;

impl crypto::SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn crypto::ActiveKeyExchange>, rustls::Error> {
        let mut rand: [u8; 32] = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut rand)
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let (pub_key, priv_key) = curve25519::X25519::generate_pair(&rand)
            .map_err(|_| rustls::Error::General(String::from("ecdh keygen error")))?;

        Ok(Box::new(X25519KeyExchange { pub_key, priv_key }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519
    }
}

/// Length of an uncompressed SEC1 encoding of a P-384 point.
const P384_PUBLIC_KEY_LEN: usize = 97;

pub struct Secp384r1KeyExchange {
    priv_key: libcrux_p384::PrivateKey,
    pub_key: [u8; P384_PUBLIC_KEY_LEN],
}

impl crypto::ActiveKeyExchange for Secp384r1KeyExchange {
    fn complete(
        self: Box<Secp384r1KeyExchange>,
        peer: &[u8],
    ) -> Result<crypto::SharedSecret, rustls::Error> {
        // RFC 8446, Section 4.2.8.2 only allows the uncompressed encoding.
        let shared_secret = libcrux_p384::PublicKey::from_uncompressed(peer)
            .and_then(|peer| peer.ecdh(&self.priv_key))
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;

        Ok(crypto::SharedSecret::from(&shared_secret.as_ref()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key[..]
    }

    fn group(&self) -> rustls::NamedGroup {
        Secp384r1.name()
    }
}

#[derive(Debug)]
pub struct Secp384r1;

impl crypto::SupportedKxGroup for Secp384r1 {
    fn start(&self) -> Result<Box<dyn crypto::ActiveKeyExchange>, rustls::Error> {
        let priv_key = libcrux_p384::PrivateKey::generate(&mut rand::rngs::SysRng)
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let mut pub_key = [0u8; P384_PUBLIC_KEY_LEN];
        libcrux_p384::PublicKey::try_from(&priv_key)
            .map_err(|_| rustls::Error::General(String::from("ecdh keygen error")))?
            .to_uncompressed(&mut pub_key);

        Ok(Box::new(Secp384r1KeyExchange { priv_key, pub_key }))
    }

    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::secp384r1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp384r1_rejects_invalid_peer_shares() {
        let peer = Secp384r1.start().unwrap();
        let valid = peer.pub_key();
        assert!(Secp384r1.start().unwrap().complete(valid).is_ok());

        // A valid point, but in the compressed encoding.
        let mut compressed = [0u8; 49];
        libcrux_p384::PublicKey::from_uncompressed(valid)
            .unwrap()
            .to_compressed(&mut compressed);

        let mut off_curve = valid.to_vec();
        off_curve[96] ^= 1;

        for share in [&compressed[..], &valid[..96], &off_curve, &[]] {
            assert_eq!(
                Secp384r1.start().unwrap().complete(share).err(),
                Some(PeerMisbehaved::InvalidKeyShare.into())
            );
        }
    }
}
