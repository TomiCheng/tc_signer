use crate::math::{naf_weight, random_bits};
use crate::{Gost3410Error, Gost3410KeyGenerationParams, Gost3410PrivateKey, Gost3410PublicKey};
use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_bigint::PaddedBigUint;
use tc_modular::{Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::{Zeroize, Zeroizing};

// Bouncy Castle's `minWeight`: the least number of nonzero digits in the NAF of x.
const MIN_WEIGHT: u32 = 64;

/// Bouncy Castle's `Gost3410KeyPairGenerator`: x is a random 256-bit value in `[1, q − 1]` whose
/// NAF weight is at least 64, and y = a^x mod p. `init` checks the parameters and builds the
/// Montgomery parameters of p.
pub struct Gost3410KeyPairGenerator<R> {
    rng: R,
    state: Option<(Gost3410KeyGenerationParams, PaddedMontyParams)>,
}

impl<R> Gost3410KeyPairGenerator<R> {
    /// A generator taking its randomness from `rng`, before `init`. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, state: None }
    }
}

impl<R> KeyPairGeneratorInit<Gost3410KeyGenerationParams> for Gost3410KeyPairGenerator<R> {
    type Error = Gost3410Error;

    /// Checks the parameters with
    /// [`Gost3410Parameters::validate`](crate::Gost3410Parameters::validate) and builds the
    /// Montgomery parameters of p. Variable time, only for public values: the parameters are
    /// public.
    fn init(&mut self, params: &Gost3410KeyGenerationParams) -> Result<(), Gost3410Error> {
        self.state = None;
        params.params.validate()?;
        let p = Odd::new(params.params.p().clone()).ok_or(Gost3410Error::InvalidModulus)?;
        self.state = Some((params.clone(), PaddedMontyParams::new(p)));
        Ok(())
    }
}

impl<R: CryptoRng> KeyPairGenerator for Gost3410KeyPairGenerator<R> {
    type PublicKey = Gost3410PublicKey;
    type PrivateKey = Gost3410PrivateKey;
    type Error = Gost3410Error;

    /// Bouncy Castle's `GenerateKeyPair`: reads the random bytes as Bouncy Castle does, 32 bytes in
    /// big-endian order, discards a candidate that fails, and gives y = a^x mod p. Constant time in
    /// x: the comparisons, the NAF weight and the exponentiation do not branch on x, and discarded
    /// candidates are wiped; only the number of draws shows in the timing, and it is independent of
    /// the final x.
    fn generate_key_pair(
        &mut self,
    ) -> Result<(Gost3410PublicKey, Gost3410PrivateKey), Gost3410Error> {
        let (params, monty) = self.state.as_mut().ok_or(Gost3410Error::NotInitialized)?;
        let q = params.params.q();
        let one = PaddedBigUint::from(1u8);
        let x = loop {
            let mut x = random_bits(&mut self.rng, 256);
            if x >= one && &x < q && naf_weight(x.as_limbs()) >= MIN_WEIGHT {
                break x;
            }
            x.zeroize();
        };
        let power = Zeroizing::new(PaddedMontyForm::new(params.params.a(), monty).pow(&x));
        let y = power.retrieve();
        Ok((
            Gost3410PublicKey::new(y, params.params.clone()),
            Gost3410PrivateKey::new(x, params.params.clone()),
        ))
    }
}
