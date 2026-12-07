use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

use crate::engine;
use crate::{MlDsaError, MlDsaParameters, MlDsaPublicKey};

/// Bouncy Castle's `MLDsaPrivateKeyParameters`: the encoding ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0, the
/// parameter set and, when known, the 32-byte seed it came from. A container: `validate` makes
/// Bouncy Castle's `FromEncoding` check. Dropping it wipes the seed and the encoding.
#[derive(Clone)]
pub struct MlDsaPrivateKey {
    params: MlDsaParameters,
    seed: Option<[u8; 32]>,
    encoding: Vec<u8>,
}

impl MlDsaPrivateKey {
    /// Bouncy Castle's `FromSeed`, ML-DSA.KeyGen_internal. Constant time in the seed but for the
    /// number of rejections in sampling.
    pub fn from_seed(params: MlDsaParameters, seed: [u8; 32]) -> Self {
        Self::generate(params, seed).0
    }

    /// Wraps the encoding ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0 unchecked, without a seed. Constant time.
    pub fn from_encoding(params: MlDsaParameters, encoding: Vec<u8>) -> Self {
        Self {
            params,
            seed: None,
            encoding,
        }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }

    /// The seed the key came from; none for a key from `from_encoding`. Constant time.
    pub fn seed(&self) -> Option<&[u8; 32]> {
        self.seed.as_ref()
    }

    /// The encoding ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `GetPublicKey`: recomputes t1 from the encoding. `InvalidKeyLength` when the
    /// length is wrong. Constant time in the secret.
    pub fn public_key(&self) -> Result<MlDsaPublicKey, MlDsaError> {
        self.validate()?;
        let t1 = engine::derive_t1(&self.params, &self.encoding);
        Ok(public_key(self.params, &self.encoding, &t1))
    }

    /// Bouncy Castle's `FromEncoding` check: the length must match the parameter set.
    /// Constant time.
    pub fn validate(&self) -> Result<(), MlDsaError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(MlDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// The private and public keys from the seed, computing t1 once. Constant time in the seed but
    /// for the number of rejections in sampling.
    pub(crate) fn generate(params: MlDsaParameters, seed: [u8; 32]) -> (Self, MlDsaPublicKey) {
        let (encoding, t1) = engine::generate_key_pair(&params, &seed);
        let public = public_key(params, &encoding, &t1);
        let private = Self {
            params,
            seed: Some(seed),
            encoding,
        };
        (private, public)
    }
}

/// The public key ρ ‖ t1. Constant time.
fn public_key(params: MlDsaParameters, encoding: &[u8], t1: &[u8]) -> MlDsaPublicKey {
    MlDsaPublicKey::from_encoding(params, [&encoding[..32], t1].concat())
}

impl AsymmetricKeyParams for MlDsaPrivateKey {
    /// True. Constant time.
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Zeroize for MlDsaPrivateKey {
    /// Wipes the seed and the encoding. Constant time.
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.encoding.zeroize();
    }
}

impl Drop for MlDsaPrivateKey {
    /// Wipes the seed and the encoding. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsaPrivateKey {}
