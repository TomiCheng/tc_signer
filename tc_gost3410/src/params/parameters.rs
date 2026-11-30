use crate::{Gost3410Error, Gost3410ValidationParameters};
use tc_bigint::PaddedBigUint;

/// Bouncy Castle's `Gost3410Parameters`: the modulus p, the order q of the subgroup, its generator
/// a, and the optional validation data.
///
/// A container, not checked at construction; the generators' and the signer's `init` call
/// [`validate`](Self::validate). Equality compares p, q and a alone, as Bouncy Castle does.
#[derive(Clone, Debug)]
pub struct Gost3410Parameters {
    p: PaddedBigUint,
    q: PaddedBigUint,
    a: PaddedBigUint,
    validation: Option<Gost3410ValidationParameters>,
}

impl Gost3410Parameters {
    /// p, q and a. Constant time.
    pub fn new(p: PaddedBigUint, q: PaddedBigUint, a: PaddedBigUint) -> Self {
        Self {
            p,
            q,
            a,
            validation: None,
        }
    }

    /// Sets the validation data. Constant time.
    pub fn with_validation(mut self, validation: Gost3410ValidationParameters) -> Self {
        self.validation = Some(validation);
        self
    }

    /// The modulus p. Constant time.
    pub fn p(&self) -> &PaddedBigUint {
        &self.p
    }

    /// The order q of the subgroup. Constant time.
    pub fn q(&self) -> &PaddedBigUint {
        &self.q
    }

    /// The generator a. Constant time.
    pub fn a(&self) -> &PaddedBigUint {
        &self.a
    }

    /// The validation data. Constant time.
    pub fn validation(&self) -> Option<&Gost3410ValidationParameters> {
        self.validation.as_ref()
    }

    /// Whether p and q are odd and above 2, q is below p and a is in `[2, p − 1]`; Bouncy Castle
    /// does not check, but the Montgomery arithmetic needs it. Variable time, only for public
    /// values: the parameters are public.
    pub fn validate(&self) -> Result<(), Gost3410Error> {
        let two = PaddedBigUint::from(2u8);
        if !self.p.bit(0) || self.p <= two {
            return Err(Gost3410Error::InvalidModulus);
        }
        if !self.q.bit(0) || self.q <= two || self.q >= self.p {
            return Err(Gost3410Error::InvalidOrder);
        }
        if self.a < two || self.a >= self.p {
            return Err(Gost3410Error::InvalidGenerator);
        }
        Ok(())
    }
}

impl PartialEq for Gost3410Parameters {
    /// Compares p, q and a. Variable time, only for public values.
    fn eq(&self, other: &Self) -> bool {
        self.p == other.p && self.q == other.q && self.a == other.a
    }
}

impl Eq for Gost3410Parameters {}
