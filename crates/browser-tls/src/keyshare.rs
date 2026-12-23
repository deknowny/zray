// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! Key shares: real keys for every group a hello offers (a browser's shares are real; DPI can
//! check that an X25519 share is a curve point and an ML-KEM key's coefficients are below q).

use rock::ecdh::{p256, p384};
use rock::mlkem;
use rock::x25519;

use crate::error::Alert;
use crate::profile::group;
use crate::{Error, rng};

/// The private half of one share.
#[allow(clippy::large_enum_variant)] // one or two live per handshake
pub enum Secret {
    X25519(x25519::PrivateKey),
    /// ML-KEM-768 decapsulation key and the hybrid's own X25519 key (separate from the
    /// standalone X25519 share, as Chrome's are).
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

fn x25519_key() -> Result<x25519::PrivateKey, Error> {
    Ok(x25519::PrivateKey::from_bytes(rng::array()?))
}

impl Share {
    /// A fresh key pair for `group`.
    pub fn generate(group_id: u16) -> Result<Self, Error> {
        match group_id {
            group::X25519 => {
                let key = x25519_key()?;
                Ok(Self {
                    group: group_id,
                    public: key.public_key().as_bytes().to_vec(),
                    secret: Secret::X25519(key),
                })
            }
            group::X25519_MLKEM768 => {
                let seed: [u8; mlkem::KEY_SEED_LEN] = rng::array()?;
                let (dk, ek) = mlkem::generate(&seed);
                let x25519 = x25519_key()?;
                let mut public = Vec::with_capacity(mlkem::ENCAPSULATION_KEY_LEN + 32);
                public.extend_from_slice(ek.as_bytes());
                public.extend_from_slice(x25519.public_key().as_bytes());
                Ok(Self {
                    group: group_id,
                    public,
                    secret: Secret::X25519MlKem768 { mlkem: dk, x25519 },
                })
            }
            group::SECP256R1 => loop {
                let bytes: [u8; 32] = rng::array()?;
                if let Ok(key) = p256::PrivateKey::from_bytes(&bytes) {
                    return Ok(Self {
                        group: group_id,
                        public: key.public_key().as_bytes().to_vec(),
                        secret: Secret::P256(key),
                    });
                }
            },
            group::SECP384R1 => loop {
                let bytes: [u8; 48] = rng::array()?;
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

    /// The standalone X25519 private key bytes (REALITY seals its session ID with it).
    #[must_use]
    pub fn x25519_private(&self) -> Option<[u8; 32]> {
        match &self.secret {
            Secret::X25519(key) => Some(*key.as_bytes()),
            _ => None,
        }
    }

    /// The shared secret with the server's share `peer` (the hybrid: ML-KEM secret, then
    /// X25519 secret).
    pub fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, Error> {
        let bad = || Error::protocol(Alert::IllegalParameter, "invalid server key share");
        match &self.secret {
            Secret::X25519(key) => {
                let peer = x25519::PublicKey::from_slice(peer).map_err(|_| bad())?;
                let shared = key.agree(&peer).map_err(|_| bad())?;
                Ok(shared.as_bytes().to_vec())
            }
            Secret::X25519MlKem768 { mlkem: dk, x25519 } => {
                if peer.len() != mlkem::CIPHERTEXT_LEN + 32 {
                    return Err(bad());
                }
                let (ciphertext, x_peer) = peer.split_at(mlkem::CIPHERTEXT_LEN);
                let kem = dk.decapsulate(ciphertext).map_err(|_| bad())?;
                let x_peer = x25519::PublicKey::from_slice(x_peer).map_err(|_| bad())?;
                let x_shared = x25519.agree(&x_peer).map_err(|_| bad())?;
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(kem.as_bytes());
                out.extend_from_slice(x_shared.as_bytes());
                Ok(out)
            }
            Secret::P256(key) => {
                let peer = p256::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(key.agree(&peer).as_bytes().to_vec())
            }
            Secret::P384(key) => {
                let peer = p384::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(key.agree(&peer).as_bytes().to_vec())
            }
        }
    }
}
