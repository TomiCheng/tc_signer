use crate::{Gost3410Error, Gost3410Parameters};
use tc_asym_cipher::AsymmetricKeyParams;
use tc_bigint::{BigUint, PaddedBigUint};
use tc_zeroize::Zeroize;

/// Bouncy Castle's `Gost3410PrivateKeyParameters`: the private x and its parameters; x is wiped on
/// drop. A container; [`validate`](Self::validate) makes the checks of Bouncy Castle's constructor.
///
/// No `Debug` or `PartialEq`, so that x is neither printed nor compared in variable time.
#[derive(Clone)]
pub struct Gost3410PrivateKey {
    x: PaddedBigUint,
    params: Gost3410Parameters,
}

impl Gost3410PrivateKey {
    /// Wraps x and the parameters, unchecked. Constant time.
    pub fn new(x: PaddedBigUint, params: Gost3410Parameters) -> Self {
        Self { x, params }
    }

    /// The private x. Constant time.
    pub fn x(&self) -> &PaddedBigUint {
        &self.x
    }

    /// The parameters. Constant time.
    pub fn params(&self) -> &Gost3410Parameters {
        &self.params
    }

    /// Whether the parameters pass and x is in `[1, q − 1]` and of at most 256 bits, as Bouncy
    /// Castle's constructor checks. Constant time in x: it tells only whether the key passes; the
    /// parameters are checked as public values.
    pub fn validate(&self) -> Result<(), Gost3410Error> {
        self.params.validate()?;
        let mut limit = BigUint::from(0u8);
        limit.set_bit(256, true);
        let limit = PaddedBigUint::from(limit);
        if self.x < PaddedBigUint::from(1u8) || &self.x >= self.params.q() || self.x >= limit {
            return Err(Gost3410Error::InvalidPrivateKey);
        }
        Ok(())
    }
}

impl AsymmetricKeyParams for Gost3410PrivateKey {
    /// A private key. Constant time.
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Drop for Gost3410PrivateKey {
    /// Wipes x. Constant time.
    fn drop(&mut self) {
        self.x.zeroize();
    }
}
