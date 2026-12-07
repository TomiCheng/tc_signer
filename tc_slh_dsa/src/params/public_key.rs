use alloc::vec::Vec;

use tc_asym_cipher::AsymmetricKeyParams;

use crate::{SlhDsaError, SlhDsaParameters};

/// Bouncy Castle's `SlhDsaPublicKeyParameters`: the encoding PK.seed ‖ PK.root and the parameter
/// set. A container: [`validate`](Self::validate) makes Bouncy Castle's `FromEncoding` check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaPublicKey {
    params: SlhDsaParameters,
    encoding: Vec<u8>,
}

impl SlhDsaPublicKey {
    /// Wraps the encoding PK.seed ‖ PK.root unchecked. Constant time.
    pub fn from_encoding(params: SlhDsaParameters, encoding: Vec<u8>) -> Self {
        Self { params, encoding }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }

    /// The encoding PK.seed ‖ PK.root. Constant time.
    pub fn encoding(&self) -> &[u8] {
        &self.encoding
    }

    /// Bouncy Castle's `FromEncoding` check: the length must match the parameter set.
    /// Constant time.
    pub fn validate(&self) -> Result<(), SlhDsaError> {
        if self.encoding.len() != self.params.public_key_length() {
            return Err(SlhDsaError::InvalidKeyLength);
        }
        Ok(())
    }

    /// PK.seed. The caller checks the length first. Constant time.
    pub(crate) fn seed(&self) -> &[u8] {
        &self.encoding[..self.params.n()]
    }

    /// PK.root. The caller checks the length first. Constant time.
    pub(crate) fn root(&self) -> &[u8] {
        &self.encoding[self.params.n()..]
    }
}

impl AsymmetricKeyParams for SlhDsaPublicKey {
    /// False. Constant time.
    fn is_private_key(&self) -> bool {
        false
    }
}
