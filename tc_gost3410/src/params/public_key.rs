use crate::{Gost3410Error, Gost3410Parameters};
use tc_asym_cipher::AsymmetricKeyParams;
use tc_bigint::PaddedBigUint;

/// Bouncy Castle's `Gost3410PublicKeyParameters`: the public key y = a^x mod p and its parameters.
/// A container; [`validate`](Self::validate) makes the checks of Bouncy Castle's constructor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gost3410PublicKey {
    y: PaddedBigUint,
    params: Gost3410Parameters,
}

impl Gost3410PublicKey {
    /// Wraps y and the parameters, unchecked. Constant time.
    pub fn new(y: PaddedBigUint, params: Gost3410Parameters) -> Self {
        Self { y, params }
    }

    /// The public y. Constant time.
    pub fn y(&self) -> &PaddedBigUint {
        &self.y
    }

    /// The parameters. Constant time.
    pub fn params(&self) -> &Gost3410Parameters {
        &self.params
    }

    /// Whether the parameters pass and y is in `[1, p − 1]`, as Bouncy Castle's constructor checks.
    /// Variable time, only for public values.
    pub fn validate(&self) -> Result<(), Gost3410Error> {
        self.params.validate()?;
        if self.y < PaddedBigUint::from(1u8) || &self.y >= self.params.p() {
            return Err(Gost3410Error::InvalidPublicKey);
        }
        Ok(())
    }
}

impl AsymmetricKeyParams for Gost3410PublicKey {
    /// A public key. Constant time.
    fn is_private_key(&self) -> bool {
        false
    }
}
