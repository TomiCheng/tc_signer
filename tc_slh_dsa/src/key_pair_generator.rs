use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_zeroize::Zeroize;

use crate::{SlhDsaError, SlhDsaKeyGenerationParams, SlhDsaPrivateKey, SlhDsaPublicKey};

/// Bouncy Castle's `SlhDsaKeyPairGenerator`: draws SK.seed, SK.prf and PK.seed and derives the
/// key pair as [`SlhDsaPrivateKey::from_seeds`] does.
#[derive(Default)]
pub struct SlhDsaKeyPairGenerator<R> {
    rng: R,
    params: Option<SlhDsaKeyGenerationParams>,
}

impl<R> SlhDsaKeyPairGenerator<R> {
    /// A generator drawing from `rng`, not yet initialized. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, params: None }
    }
}

impl<R> KeyPairGeneratorInit<SlhDsaKeyGenerationParams> for SlhDsaKeyPairGenerator<R> {
    type Error = SlhDsaError;

    /// Takes the parameter set. Constant time.
    fn init(&mut self, params: &SlhDsaKeyGenerationParams) -> Result<(), SlhDsaError> {
        self.params = Some(*params);
        Ok(())
    }
}

impl<R: CryptoRng> KeyPairGenerator for SlhDsaKeyPairGenerator<R> {
    type PublicKey = SlhDsaPublicKey;
    type PrivateKey = SlhDsaPrivateKey;
    type Error = SlhDsaError;

    /// Bouncy Castle's `GenerateKeyPair`: draws the three seeds in turn from the random source and
    /// wipes them after use. Constant time in the seeds.
    fn generate_key_pair(&mut self) -> Result<(SlhDsaPublicKey, SlhDsaPrivateKey), SlhDsaError> {
        let params = self.params.as_ref().ok_or(SlhDsaError::NotInitialized)?;
        let n = params.params().n();
        let mut seeds = [0u8; 96];
        self.rng.fill_bytes(&mut seeds[..3 * n]);
        let key = SlhDsaPrivateKey::from_seeds(
            params.params(),
            &seeds[..n],
            &seeds[n..2 * n],
            &seeds[2 * n..3 * n],
        );
        seeds.zeroize();
        let key = key?;
        Ok((key.public_key()?, key))
    }
}
