use crate::MlDsaParameters;

/// Bouncy Castle's `MLDsaKeyGenerationParameters` without the random source, which the
/// generator takes when it is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaKeyGenerationParams {
    params: MlDsaParameters,
}

impl MlDsaKeyGenerationParams {
    /// Key generation for `params`. Constant time.
    pub fn new(params: MlDsaParameters) -> Self {
        Self { params }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlDsaParameters {
        self.params
    }
}
