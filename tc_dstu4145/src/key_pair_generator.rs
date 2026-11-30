use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_bigint::PaddedBigUint;
use tc_ec_core::{Curve, Point};
use tc_ec_key::{EcError, EcKeyGenerationParams, EcKeyPairGenerator, EcPrivateKey, EcPublicKey};

/// Bouncy Castle's `Dstu4145KeyPairGenerator`: d as `EcKeyPairGenerator` makes it, but the public
/// key is Q = −d·G, the convention of DSTU 4145.
pub struct Dstu4145KeyPairGenerator<C: Curve, R> {
    inner: EcKeyPairGenerator<C, R>,
}

impl<C: Curve, R> Dstu4145KeyPairGenerator<C, R> {
    /// A generator taking its randomness from `rng`, before `init`. Constant time.
    pub fn new(rng: R) -> Self {
        Self {
            inner: EcKeyPairGenerator::new(rng),
        }
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, R> KeyPairGeneratorInit<EcKeyGenerationParams<C>>
    for Dstu4145KeyPairGenerator<C, R>
{
    type Error = EcError;

    /// Hands over to `EcKeyPairGenerator::init`. Variable time, on the public G alone.
    fn init(&mut self, params: &EcKeyGenerationParams<C>) -> Result<(), EcError> {
        self.inner.init(params)
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, R: CryptoRng> KeyPairGenerator
    for Dstu4145KeyPairGenerator<C, R>
{
    type PublicKey = EcPublicKey<C>;
    type PrivateKey = EcPrivateKey<C>;
    type Error = EcError;

    /// Bouncy Castle's `GenerateKeyPair`: the key pair of `EcKeyPairGenerator` with the public key
    /// negated. Constant time in d as far as `EcKeyPairGenerator` is; the negation handles the
    /// public Q alone.
    fn generate_key_pair(&mut self) -> Result<(EcPublicKey<C>, EcPrivateKey<C>), EcError> {
        let (public_key, private_key) = self.inner.generate_key_pair()?;
        let q = public_key.q().negate();
        Ok((EcPublicKey::new(public_key.g().clone(), &q)?, private_key))
    }
}
