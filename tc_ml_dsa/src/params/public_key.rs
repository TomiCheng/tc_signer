use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;

use crate::engine;
use crate::{MlDsaError, MlDsaParameters};

/// Bouncy Castle's `MLDsaPublicKeyParameters`: the encoding ρ ‖ t1 and the parameter set. A
/// container: [`validate`](Self::validate) makes Bouncy Castle's `FromEncoding` check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaPublicKey {
    params: MlDsaParameters,
    encoding: Vec<u8>,
}

impl MlDsaPublicKey {
    /// Wraps the encoding ρ ‖ t1 unchecked. Constant time.
    pub fn from_encoding(params: MlDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }

    /// The encoding ρ ‖ t1. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `FromEncoding` check: the length must match the parameter set.
    /// Constant time.
    pub fn validate(&self) -> Result<(), MlDsaError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(MlDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// tr = H(ρ ‖ t1). Constant time.
    pub(crate) fn hash(&self) -> [u8; 64] {
        engine::public_key_hash(&self.encoding)
    }
}

impl AsymmetricKeyParams for MlDsaPublicKey {
    /// False. Constant time.
    fn is_private_key(&self) -> bool {
        false
    }
}
