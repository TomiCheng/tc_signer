use crate::SlhDsaParameters;

/// Bouncy Castle's `SlhDsaKeyGenerationParameters` without the random source, which the
/// generator takes when it is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaKeyGenerationParams {
    params: SlhDsaParameters,
}

impl SlhDsaKeyGenerationParams {
    /// Key generation for `params`. Constant time.
    pub fn new(params: SlhDsaParameters) -> Self {
        Self { params }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> SlhDsaParameters {
        self.params
    }
}
