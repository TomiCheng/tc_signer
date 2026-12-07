use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_zeroize::Zeroize;

use crate::{MlDsaError, MlDsaKeyGenerationParams, MlDsaPrivateKey, MlDsaPublicKey};

/// Bouncy Castle's `MLDsaKeyPairGenerator`: draws a 32-byte seed and derives the key pair as
/// [`MlDsaPrivateKey::from_seed`] does.
#[derive(Default)]
pub struct MlDsaKeyPairGenerator<R> {
    rng: R,
    params: Option<MlDsaKeyGenerationParams>,
}

impl<R> MlDsaKeyPairGenerator<R> {
    /// A generator drawing from `rng`, not yet initialized. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, params: None }
    }
}

impl<R> KeyPairGeneratorInit<MlDsaKeyGenerationParams> for MlDsaKeyPairGenerator<R> {
    type Error = MlDsaError;

    /// Takes the parameter set. Constant time.
    fn init(&mut self, params: &MlDsaKeyGenerationParams) -> Result<(), MlDsaError> {
        self.params = Some(*params);
        Ok(())
    }
}

impl<R: CryptoRng> KeyPairGenerator for MlDsaKeyPairGenerator<R> {
    type PublicKey = MlDsaPublicKey;
    type PrivateKey = MlDsaPrivateKey;
    type Error = MlDsaError;

    /// Bouncy Castle's `GenerateKeyPair`: draws the seed from the random source and wipes it after
    /// use. Constant time in the seed but for the number of rejections in sampling.
    fn generate_key_pair(&mut self) -> Result<(MlDsaPublicKey, MlDsaPrivateKey), MlDsaError> {
        let params = self.params.as_ref().ok_or(MlDsaError::NotInitialized)?;
        let mut seed = [0u8; 32];
        self.rng.fill_bytes(&mut seed);
        let (private_key, public_key) = MlDsaPrivateKey::generate(params.params(), seed);
        seed.zeroize();
        Ok((public_key, private_key))
    }
}
