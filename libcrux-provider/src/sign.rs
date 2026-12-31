use alloc::boxed::Box;
use alloc::string::String;
use alloc::{vec, vec::Vec};

use der::oid::Arc as OidArc;
use der::{Tag, Tagged};
use pkcs8::{DecodePrivateKey, KeyError, ObjectIdentifier};
use rand::rand_core::UnwrapErr;
use rand::TryRng as _;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};
use sec1::EcPrivateKey;

use libcrux::algorithms::{ecdsa, ed25519, rsapss};

#[derive(Clone, Debug, Copy)]
pub enum EcdsaSignatureScheme {
    /// ECDSA backed by the NIST P256 curve.
    #[allow(non_camel_case_types)]
    ECDSA_NISTP256_SHA256,
}

pub enum LibcruxSigningKey {
    RsaPss {
        n: Vec<u8>,
        d: Vec<u8>,
        hash_algo: rsapss::DigestAlgorithm,
    },
    Ecdsa(ecdsa::p256::PrivateKey, EcdsaSignatureScheme),
    /// ECDSA backed by the NIST P384 curve, using SHA-384.
    EcdsaP384(ecdsa::p384::PrivateKey),
    Ed25519([u8; 32]),
}

impl LibcruxSigningKey {
    pub fn new_ed25519(sk: [u8; 32]) -> Self {
        Self::Ed25519(sk)
    }
}

impl TryFrom<PrivateKeyDer<'_>> for LibcruxSigningKey {
    type Error = pkcs8::Error;

    fn try_from(value: PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
        match value {
            PrivateKeyDer::Pkcs8(der) => {
                let private_key_info =
                    pkcs8::PrivateKeyInfoOwned::from_pkcs8_der(der.secret_pkcs8_der())
                        .map_err(|_| pkcs8::Error::KeyMalformed(KeyError::Invalid))?;
                let algo_oid_arcs: Vec<OidArc> = private_key_info.algorithm.oid.arcs().collect();

                match algo_oid_arcs.as_slice() {
                    // `id-ecPublicKey' from RFC 3279
                    [1, 2, 840, 10045, 2, 1] => {
                        let parameter = private_key_info
                            .algorithm
                            .parameters
                            .ok_or(pkcs8::Error::KeyMalformed(KeyError::Invalid))?;
                        if parameter.tag() != Tag::ObjectIdentifier {
                            return Err(pkcs8::Error::KeyMalformed(KeyError::Invalid));
                        }

                        let parameter_oid =
                            ObjectIdentifier::from_bytes(parameter.value()).unwrap();
                        let parameter_oid_arcs: Vec<OidArc> = parameter_oid.arcs().collect();

                        let key_bytes = private_key_info.private_key.as_bytes();
                        let scalar = EcPrivateKey::try_from(key_bytes)
                            .map_err(|_| pkcs8::Error::KeyMalformed(KeyError::Invalid))?
                            .private_key;

                        match parameter_oid_arcs.as_slice() {
                            // `secp256r1`
                            [1, 2, 840, 10045, 3, 1, 7] => scalar
                                .try_into()
                                .map(|key| {
                                    Self::Ecdsa(key, EcdsaSignatureScheme::ECDSA_NISTP256_SHA256)
                                })
                                .map_err(|_| pkcs8::Error::KeyMalformed(KeyError::Invalid)),
                            // `secp384r1`
                            [1, 3, 132, 0, 34] => scalar
                                .try_into()
                                .map(Self::EcdsaP384)
                                .map_err(|_| pkcs8::Error::KeyMalformed(KeyError::Invalid)),
                            _ => Err(pkcs8::Error::KeyMalformed(KeyError::Invalid)),
                        }
                    }
                    // `rsaEncryption` from RFC3279 / PKCS#1
                    [1, 2, 840, 113549, 1, 1, 1] => {
                        let key_bytes = private_key_info.private_key.as_bytes();
                        let rsa_priv_key = pkcs1::RsaPrivateKeyRef::try_from(key_bytes)
                            .map_err(|_| pkcs8::Error::KeyMalformed(KeyError::Invalid))?;

                        if !matches!(rsa_priv_key.public_exponent.as_bytes(), [1, 0, 1]) {
                            return Err(pkcs8::Error::ParametersMalformed);
                        }

                        // `n` (the modulus) fixes the key length; left-pad `d` (always < n)
                        // to match, since libcrux's `from_components` requires equal lengths.
                        let n = rsa_priv_key.modulus.as_bytes().to_vec();
                        let d_bytes = rsa_priv_key.private_exponent.as_bytes();
                        let mut d = vec![0u8; n.len()];
                        d[n.len() - d_bytes.len()..].copy_from_slice(d_bytes);

                        Ok(Self::RsaPss {
                            n,
                            d,
                            hash_algo: rsapss::DigestAlgorithm::Sha2_256,
                        })
                    }
                    _ => Err(pkcs8::Error::KeyMalformed(KeyError::Invalid)),
                }
            }
            _ => Err(pkcs8::Error::KeyMalformed(KeyError::Invalid)),
        }
    }
}

impl core::fmt::Debug for LibcruxSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LibcruxSigningKey::RsaPss { n, d: _, hash_algo } => f
                .debug_struct("RsaPss")
                .field("modulus_len", &n.len())
                .field("private_exponent", &"<redacted>")
                .field("hash_algo", hash_algo)
                .finish(),
            LibcruxSigningKey::Ecdsa(_, scheme) => f
                .debug_struct("Ecdsa")
                .field("private_key", &"<redacted>")
                .field("scheme", scheme)
                .finish(),
            LibcruxSigningKey::EcdsaP384(_) => f
                .debug_struct("EcdsaP384")
                .field("private_key", &"<redacted>")
                .finish(),
            LibcruxSigningKey::Ed25519(_) => f
                .debug_struct("Ed25519")
                .field("private_key", &"<redacted>")
                .finish(),
        }
    }
}

impl Clone for LibcruxSigningKey {
    fn clone(&self) -> Self {
        match self {
            LibcruxSigningKey::Ecdsa(key, scheme) => {
                let key_slice: &[u8; 32] = key.as_ref();
                let key = ecdsa::p256::PrivateKey::try_from(key_slice).unwrap();
                LibcruxSigningKey::Ecdsa(key, *scheme)
            }
            LibcruxSigningKey::EcdsaP384(key) => {
                let key_slice: &[u8; 48] = key.as_ref();
                let key = ecdsa::p384::PrivateKey::try_from(key_slice).unwrap();
                LibcruxSigningKey::EcdsaP384(key)
            }
            LibcruxSigningKey::Ed25519(key) => LibcruxSigningKey::Ed25519(*key),
            LibcruxSigningKey::RsaPss { n, d, hash_algo } => LibcruxSigningKey::RsaPss {
                n: n.clone(),
                d: d.clone(),
                hash_algo: *hash_algo,
            },
        }
    }
}
impl SigningKey for LibcruxSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme()) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            LibcruxSigningKey::RsaPss { .. } => SignatureAlgorithm::RSA,
            LibcruxSigningKey::Ecdsa(_, _) | LibcruxSigningKey::EcdsaP384(_) => {
                SignatureAlgorithm::ECDSA
            }
            LibcruxSigningKey::Ed25519(_) => SignatureAlgorithm::ED25519,
        }
    }
}

impl Signer for LibcruxSigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        match self {
            LibcruxSigningKey::RsaPss { n, d, hash_algo } => {
                let mut sig = vec![0u8; n.len()];
                let mut salt = [0u8; 32];
                rand::rngs::SysRng.try_fill_bytes(&mut salt).map_err(|_| {
                    rustls::Error::General(String::from("error generating random salt"))
                })?;
                let n = n.as_slice();
                let d = d.as_slice();

                let priv_key = rsapss::VarLenPrivateKey::from_components(n, d).map_err(|_| {
                    rustls::Error::General(String::from("error building private key"))
                })?;
                rsapss::sign_varlen(*hash_algo, &priv_key, message, &salt, sig.as_mut_slice())
                    .map_err(|_| rustls::Error::General(String::from("error signing")))?;

                Ok(sig)
            }

            LibcruxSigningKey::Ecdsa(private_key, scheme) => match scheme {
                EcdsaSignatureScheme::ECDSA_NISTP256_SHA256 => {
                    let mut rng = UnwrapErr(rand::rngs::SysRng);
                    let alg = ecdsa::DigestAlgorithm::Sha256;
                    let nonce = ecdsa::p256::Nonce::random(&mut rng)
                        .map_err(|_| rustls::Error::General(String::from("signing error")))?;
                    let sig = ecdsa::p256::sign(alg, message, private_key, &nonce)
                        .map_err(|_| rustls::Error::General(String::from("signing error")))?;
                    Ok(sig.to_der().to_vec())
                }
            },

            LibcruxSigningKey::EcdsaP384(private_key) => {
                let mut rng = UnwrapErr(rand::rngs::SysRng);
                let alg = ecdsa::DigestAlgorithm::Sha384;
                let nonce = ecdsa::p384::Nonce::random(&mut rng)
                    .map_err(|_| rustls::Error::General(String::from("signing error")))?;
                let sig = ecdsa::p384::sign(alg, message, private_key, &nonce)
                    .map_err(|_| rustls::Error::General(String::from("signing error")))?;
                Ok(sig.to_der().to_vec())
            }

            LibcruxSigningKey::Ed25519(sk) => ed25519::sign(message, sk)
                .map_err(|_| rustls::Error::General(String::from("signing error")))
                .map(|sig| sig.to_vec()),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        match self {
            LibcruxSigningKey::RsaPss {
                hash_algo: rsapss::DigestAlgorithm::Sha2_256,
                ..
            } => SignatureScheme::RSA_PSS_SHA256,
            LibcruxSigningKey::RsaPss {
                hash_algo: rsapss::DigestAlgorithm::Sha2_384,
                ..
            } => SignatureScheme::RSA_PSS_SHA384,
            LibcruxSigningKey::RsaPss {
                hash_algo: rsapss::DigestAlgorithm::Sha2_512,
                ..
            } => SignatureScheme::RSA_PSS_SHA512,
            LibcruxSigningKey::Ecdsa(_, EcdsaSignatureScheme::ECDSA_NISTP256_SHA256) => {
                SignatureScheme::ECDSA_NISTP256_SHA256
            }
            LibcruxSigningKey::EcdsaP384(_) => SignatureScheme::ECDSA_NISTP384_SHA384,
            LibcruxSigningKey::Ed25519(_) => SignatureScheme::ED25519,
        }
    }
}
