use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hash::Hasher;
use crate::tree::Tree;
use crate::{SlhDsaError, SlhDsaParameters, SlhDsaPublicKey};

/// Bouncy Castle's `SlhDsaPrivateKeyParameters`: the encoding SK.seed ‖ SK.prf ‖ PK.seed ‖
/// PK.root and the parameter set. A container: [`validate`](Self::validate) makes Bouncy
/// Castle's `FromEncoding` check. Dropping it wipes the encoding.
#[derive(Clone)]
pub struct SlhDsaPrivateKey {
    params: SlhDsaParameters,
    encoding: Vec<u8>,
}

impl SlhDsaPrivateKey {
    /// slh_keygen_internal of FIPS 205: computes PK.root from the three n-byte seeds.
    /// `InvalidKeyLength` when a seed has the wrong length. Constant time in the seeds.
    pub fn from_seeds(
        params: SlhDsaParameters,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self, SlhDsaError> {
        let n = params.n();
        if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        let hasher = Hasher::new(params, pk_seed);
        let mut root = [0u8; 32];
        Tree::new(params, &hasher, sk_seed).ht_root(&mut root[..n]);
        Ok(Self {
            params,
            encoding: [sk_seed, sk_prf, pk_seed, &root[..n]].concat(),
        })
    }

    /// Wraps the encoding SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root unchecked; PK.root is taken as
    /// given, not recomputed. Constant time.
    pub fn from_encoding(params: SlhDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }

    /// The encoding SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `GetPublicKey`: PK.seed ‖ PK.root from the encoding. `InvalidKeyLength`
    /// when the length is wrong. Constant time: it depends only on the public length.
    pub fn public_key(&self) -> Result<SlhDsaPublicKey, SlhDsaError> {
        self.validate()?;
        let public = self.encoding[2 * self.params.n()..].to_vec();
        Ok(SlhDsaPublicKey::from_encoding(self.params, public))
    }

    /// Bouncy Castle's `FromEncoding` check: the length must match the parameter set.
    /// Constant time.
    pub fn validate(&self) -> Result<(), SlhDsaError> {
        if self.encoding.len() != self.params.private_key_length() {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// SK.seed. The caller checks the length first. Constant time.
    pub(crate) fn sk_seed(&self) -> &[u8] {
        &self.encoding[..self.params.n()]
    }

    /// SK.prf. The caller checks the length first. Constant time.
    pub(crate) fn sk_prf(&self) -> &[u8] {
        let n = self.params.n();
        &self.encoding[n..2 * n]
    }

    /// PK.seed. The caller checks the length first. Constant time.
    pub(crate) fn pk_seed(&self) -> &[u8] {
        let n = self.params.n();
        &self.encoding[2 * n..3 * n]
    }

    /// PK.root. The caller checks the length first. Constant time.
    pub(crate) fn pk_root(&self) -> &[u8] {
        &self.encoding[3 * self.params.n()..]
    }
}

impl AsymmetricKeyParams for SlhDsaPrivateKey {
    /// True. Constant time.
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Zeroize for SlhDsaPrivateKey {
    /// Wipes the encoding. Constant time.
    fn zeroize(&mut self) {
        self.encoding.zeroize();
    }
}

impl Drop for SlhDsaPrivateKey {
    /// Wipes the encoding. Constant time.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SlhDsaPrivateKey {}
