use crate::Gost3410Parameters;

/// Bouncy Castle's `Gost3410KeyGenerationParameters` without the random source, which the generator
/// takes at construction. Bouncy Castle can also look the parameters up by the OID of a CryptoPro
/// parameter set; there is no such lookup here.
#[derive(Clone)]
pub struct Gost3410KeyGenerationParams {
    pub(crate) params: Gost3410Parameters,
}

impl Gost3410KeyGenerationParams {
    /// Wraps the parameters, which the generator's `init` checks. Constant time.
    pub fn new(params: Gost3410Parameters) -> Self {
        Self { params }
    }

    /// The parameters. Constant time.
    pub fn params(&self) -> &Gost3410Parameters {
        &self.params
    }

    /// Bouncy Castle's `Strength`: the bits of p, less one. Constant time.
    pub fn strength(&self) -> u32 {
        self.params.p().bits().saturating_sub(1)
    }
}
