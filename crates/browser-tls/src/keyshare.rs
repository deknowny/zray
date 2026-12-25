//! Key shares: real keys for every group a hello offers (a browser's shares are real; DPI can
//! check that an X25519 share is a curve point and an ML-KEM key's coefficients are below q).

use rock::ecdh::{p256, p384};
use rock::mlkem;
use rock::x25519;
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::SecretBytes;
use crate::error::Alert;
use crate::profile::group;
use crate::rng::{self, Source};

/// The private half of one share.
#[allow(clippy::large_enum_variant)] // one or two live per handshake
pub enum Secret {
    X25519(x25519::PrivateKey),
    /// ML-KEM-768 decapsulation key and the hybrid's X25519 key.
    X25519MlKem768 {
        mlkem: mlkem::DecapsulationKey,
        x25519: x25519::PrivateKey,
    },
    P256(p256::PrivateKey),
    P384(p384::PrivateKey),
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::X25519(_) => "Secret::X25519",
            Self::X25519MlKem768 { .. } => "Secret::X25519MlKem768",
            Self::P256(_) => "Secret::P256",
            Self::P384(_) => "Secret::P384",
        })
    }
}

/// One offered share: group, public bytes on the wire, private key.
#[derive(Debug)]
pub struct Share {
    pub group: u16,
    pub public: Vec<u8>,
    pub secret: Secret,
}

impl Share {
    /// A fresh key pair for `group` from the operating system's randomness.
    pub fn generate(group_id: u16) -> Result<Self, Error> {
        Self::generate_with(group_id, &mut rng::Os)
    }

    /// A fresh key pair for `group`.
    pub fn generate_with(group_id: u16, source: &mut dyn Source) -> Result<Self, Error> {
        match group_id {
            group::X25519 | group::X25519_MLKEM768 => {
                let mut key = Zeroizing::new([0; 32]);
                source.fill(&mut key[..])?;
                Self::with_x25519(group_id, &key, source)
            }
            group::SECP256R1 => loop {
                let mut bytes = Zeroizing::new([0; 32]);
                source.fill(&mut bytes[..])?;
                if let Ok(key) = p256::PrivateKey::from_bytes(&bytes) {
                    return Ok(Self {
                        group: group_id,
                        public: key.public_key().as_bytes().to_vec(),
                        secret: Secret::P256(key),
                    });
                }
            },
            group::SECP384R1 => loop {
                let mut bytes = Zeroizing::new([0; 48]);
                source.fill(&mut bytes[..])?;
                if let Ok(key) = p384::PrivateKey::from_bytes(&bytes) {
                    return Ok(Self {
                        group: group_id,
                        public: key.public_key().as_bytes().to_vec(),
                        secret: Secret::P384(key),
                    });
                }
            },
            _ => Err(Error::protocol(
                Alert::IllegalParameter,
                "unsupported key share group",
            )),
        }
    }

    /// The X25519 or X25519MLKEM768 share with the given X25519 private key.
    pub fn with_x25519(
        group_id: u16,
        key: &[u8; 32],
        source: &mut dyn Source,
    ) -> Result<Self, Error> {
        let x25519 = x25519::PrivateKey::from_bytes(*key);
        if group_id != group::X25519_MLKEM768 {
            return Ok(Self {
                group: group::X25519,
                public: x25519.public_key().as_bytes().to_vec(),
                secret: Secret::X25519(x25519),
            });
        }
        let mut seed = Zeroizing::new([0; mlkem::KEY_SEED_LEN]);
        source.fill(&mut seed[..])?;
        let (dk, ek) = mlkem::generate(&seed);
        let mut public = Vec::with_capacity(mlkem::ENCAPSULATION_KEY_LEN + 32);
        public.extend_from_slice(ek.as_bytes());
        public.extend_from_slice(x25519.public_key().as_bytes());
        Ok(Self {
            group: group_id,
            public,
            secret: Secret::X25519MlKem768 { mlkem: dk, x25519 },
        })
    }

    /// The standalone X25519 private key bytes (REALITY seals its session ID with it).
    #[must_use]
    pub fn x25519_private(&self) -> Option<&[u8; 32]> {
        match &self.secret {
            Secret::X25519(key) => Some(key.as_bytes()),
            _ => None,
        }
    }

    /// The shared secret with the server's share `peer` (the hybrid: ML-KEM secret, then
    /// X25519 secret). The secrets are read by reference: moving one out of its `Result` would
    /// leave a copy behind.
    pub fn agree(&self, peer: &[u8]) -> Result<SecretBytes, Error> {
        let bad = || Error::protocol(Alert::IllegalParameter, "invalid server key share");
        match &self.secret {
            Secret::X25519(key) => {
                let peer = x25519::PublicKey::from_slice(peer).map_err(|_| bad())?;
                match &key.agree(&peer) {
                    Ok(shared) => Ok(shared.as_bytes().to_vec().into()),
                    Err(_) => Err(bad()),
                }
            }
            Secret::X25519MlKem768 { mlkem: dk, x25519 } => {
                if peer.len() != mlkem::CIPHERTEXT_LEN + 32 {
                    return Err(bad());
                }
                let (ciphertext, x_peer) = peer.split_at(mlkem::CIPHERTEXT_LEN);
                let x_peer = x25519::PublicKey::from_slice(x_peer).map_err(|_| bad())?;
                match (&dk.decapsulate(ciphertext), &x25519.agree(&x_peer)) {
                    (Ok(kem), Ok(x_shared)) => {
                        let mut out = SecretBytes::new(Vec::with_capacity(64));
                        out.extend_from_slice(kem.as_bytes());
                        out.extend_from_slice(x_shared.as_bytes());
                        Ok(out)
                    }
                    _ => Err(bad()),
                }
            }
            Secret::P256(key) => {
                let peer = p256::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(key.agree(&peer).as_bytes().to_vec().into())
            }
            Secret::P384(key) => {
                let peer = p384::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(key.agree(&peer).as_bytes().to_vec().into())
            }
        }
    }
}
