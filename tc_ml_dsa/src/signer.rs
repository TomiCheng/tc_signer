use alloc::vec::Vec;

use rand_core::CryptoRng;
use tc_digest::Digest;
use tc_keccak::ShakeDigest;
use tc_sha::Sha512Digest;
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, Signer, SignerInit};
use tc_zeroize::Zeroize;

use crate::engine;
use crate::{MlDsaError, MlDsaParameters, MlDsaPrivateKey, MlDsaPublicKey};

// DER of id-sha512, 2.16.840.1.101.3.4.2.3
const SHA512_OID: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
];

/// Deterministic signing that draws no randomness, Bouncy Castle's `deterministic = true`: rnd is
/// 32 zero bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Deterministic;

mod sealed {
    pub trait Randomness {
        /// Fills rnd for one signature. Constant time.
        fn fill(&mut self, rnd: &mut [u8; 32]);
    }
}

use sealed::Randomness;

impl<R: CryptoRng> Randomness for R {
    /// Draws rnd from the random source. Constant time.
    fn fill(&mut self, rnd: &mut [u8; 32]) {
        self.fill_bytes(rnd);
    }
}

impl Randomness for Deterministic {
    /// Fixes rnd at zero. Constant time.
    fn fill(&mut self, rnd: &mut [u8; 32]) {
        rnd.fill(0);
    }
}

enum Key {
    Private(alloc::boxed::Box<MlDsaPrivateKey>),
    Public(MlDsaPublicKey),
}

impl Key {
    /// The key's parameter set. Constant time.
    fn params(&self) -> MlDsaParameters {
        match self {
            Self::Private(key) => key.params(),
            Self::Public(key) => key.params(),
        }
    }

    /// tr = H(ρ ‖ t1), read from a private key or computed from a public one. Constant time.
    fn tr(&self) -> [u8; 64] {
        match self {
            Self::Private(key) => engine::private_key_hash(key.encoding()),
            Self::Public(key) => key.hash(),
        }
    }
}

/// What both signers share: the parameter set, the randomness, the context and the key.
struct Core<R> {
    params: MlDsaParameters,
    rng: R,
    context: Vec<u8>,
    key: Option<Key>,
}

impl<R: Randomness> Core<R> {
    /// Not yet initialized. Constant time.
    fn new(params: MlDsaParameters, rng: R) -> Self {
        Self {
            params,
            rng,
            context: Vec::new(),
            key: None,
        }
    }

    /// Takes the key, and the context when one is given; on failure the key is cleared and the
    /// context kept. Constant time.
    fn init(&mut self, key: Key, context: Option<&[u8]>) -> Result<(), MlDsaError> {
        self.key = None;
        if key.params() != self.params {
            return Err(MlDsaError::ParameterMismatch);
        }
        if context.is_some_and(|context| context.len() > 255) {
            return Err(MlDsaError::ContextTooLong);
        }
        match &key {
            Key::Private(key) => key.validate()?,
            Key::Public(key) => key.validate()?,
        }
        if let Some(context) = context {
            self.context = context.to_vec();
        }
        self.key = Some(key);
        Ok(())
    }

    // tr ‖ domain ‖ |ctx| ‖ ctx
    /// Starts μ: tr ‖ domain ‖ |ctx| ‖ ctx. Constant time.
    fn begin(&self, domain: u8) -> Result<ShakeDigest, MlDsaError> {
        let key = self.key.as_ref().ok_or(MlDsaError::NotInitialized)?;
        let mut digest = ShakeDigest::new(256);
        digest.update(&key.tr());
        digest.update(&[domain, self.context.len() as u8]);
        digest.update(&self.context);
        Ok(digest)
    }

    /// Signs μ into `output`. Variable time, as [`MlDsaSigner`] details.
    fn sign(&mut self, digest: ShakeDigest, output: &mut [u8]) -> Result<usize, MlDsaError> {
        let Some(Key::Private(key)) = &self.key else {
            return Err(match self.key {
                None => MlDsaError::NotInitialized,
                Some(_) => MlDsaError::NotForSigning,
            });
        };
        let length = self.params.signature_length();
        let output = output.get_mut(..length).ok_or(MlDsaError::OutputTooShort)?;
        let mut rnd = [0u8; 32];
        self.rng.fill(&mut rnd);
        let result = engine::sign(&self.params, digest, key.encoding(), &rnd, output);
        rnd.zeroize();
        result.map(|()| length)
    }

    /// Verifies the signature of μ. Variable time: use only on public values.
    fn verify(&self, digest: ShakeDigest, signature: &[u8]) -> Result<bool, MlDsaError> {
        let Some(Key::Public(key)) = &self.key else {
            return Err(match self.key {
                None => MlDsaError::NotInitialized,
                Some(_) => MlDsaError::NotForVerification,
            });
        };
        Ok(engine::verify(
            &self.params,
            digest,
            key.encoding(),
            signature,
        ))
    }
}

/// Bouncy Castle's `MLDsaSigner`: pure ML-DSA, ML-DSA.Sign and ML-DSA.Verify of FIPS 204. It signs
/// with the private key and verifies with the public key; `R` is the random source of hedged
/// signing, or [`Deterministic`].
///
/// Signing is variable time, as FIPS 204 and the reference implementation are: the number of
/// rounds of rejection sampling depends on the secret, and each round reveals which check
/// rejected it, the first coefficient out of bound, and SampleInBall's timing in that round's
/// c̃, which is never published for a rejected round. It is constant time in the secret
/// otherwise. Verifying is variable time and handles only public values.
pub struct MlDsaSigner<R> {
    core: Core<R>,
    digest: Option<ShakeDigest>,
}

impl<R: CryptoRng> MlDsaSigner<R> {
    /// Draws each signature's rnd from `rng`, Bouncy Castle's `deterministic = false`.
    /// Constant time.
    pub fn new(params: MlDsaParameters, rng: R) -> Self {
        Self {
            core: Core::new(params, rng),
            digest: None,
        }
    }
}

impl MlDsaSigner<Deterministic> {
    /// Fixes rnd at zero, Bouncy Castle's `deterministic = true`. Constant time.
    pub fn deterministic(params: MlDsaParameters) -> Self {
        Self {
            core: Core::new(params, Deterministic),
            digest: None,
        }
    }
}

impl<R: Randomness> MlDsaSigner<R> {
    /// Starts the next message. Constant time.
    fn start(&mut self) -> Result<(), MlDsaError> {
        self.digest = Some(self.core.begin(0)?);
        Ok(())
    }

    /// Takes the key and the context, then starts the first message. Constant time.
    fn init_key(&mut self, key: Key, context: Option<&[u8]>) -> Result<(), MlDsaError> {
        self.digest = None;
        self.core.init(key, context)?;
        self.start()
    }
}

impl<R: Randomness> SignerInit<MlDsaPrivateKey> for MlDsaSigner<R> {
    type Error = MlDsaError;

    /// Prepares to sign with the private key. `ParameterMismatch` for another parameter set.
    /// Constant time.
    fn init(&mut self, key: &MlDsaPrivateKey) -> Result<(), MlDsaError> {
        self.init_key(Key::Private(alloc::boxed::Box::new(key.clone())), None)
    }
}

impl<R: Randomness> SignerInit<MlDsaPublicKey> for MlDsaSigner<R> {
    type Error = MlDsaError;

    /// Prepares to verify with the public key. `ParameterMismatch` for another parameter set.
    /// Constant time.
    fn init(&mut self, key: &MlDsaPublicKey) -> Result<(), MlDsaError> {
        self.init_key(Key::Public(key.clone()), None)
    }
}

impl<R: Randomness> Signer for MlDsaSigner<R> {
    type Error = MlDsaError;

    /// The length of a signature in bytes. Constant time.
    fn max_signature_size(&self) -> usize {
        self.core.params.signature_length()
    }

    /// Adds message bytes. Constant time.
    fn update(&mut self, input: &[u8]) -> Result<(), MlDsaError> {
        self.digest
            .as_mut()
            .ok_or(MlDsaError::NotInitialized)?
            .update(input);
        Ok(())
    }

    /// Signs and starts over. Variable time, as the type's documentation details.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, MlDsaError> {
        let digest = self.digest.take().ok_or(MlDsaError::NotInitialized)?;
        let result = self.core.sign(digest, output);
        self.start()?;
        result
    }

    /// Verifies and starts over. Variable time: use only on public values.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, MlDsaError> {
        let digest = self.digest.take().ok_or(MlDsaError::NotInitialized)?;
        let result = self.core.verify(digest, signature);
        self.start()?;
        result
    }

    /// Drops the message and keeps the key. Constant time.
    fn reset(&mut self) {
        let _ = self.start();
    }
}

/// Bouncy Castle's `HashMLDsaSigner`: HashML-DSA, which first hashes the message with SHA-512,
/// HashML-DSA.Sign and HashML-DSA.Verify of FIPS 204, with names such as
/// "ML-DSA-44-WITH-SHA512". Its timing is that of [`MlDsaSigner`].
pub struct HashMlDsaSigner<R> {
    core: Core<R>,
    pre_hash: Sha512Digest,
}

impl<R: CryptoRng> HashMlDsaSigner<R> {
    /// Draws each signature's rnd from `rng`. Constant time.
    pub fn new(params: MlDsaParameters, rng: R) -> Self {
        Self {
            core: Core::new(params, rng),
            pre_hash: Sha512Digest::new(),
        }
    }
}

impl HashMlDsaSigner<Deterministic> {
    /// Fixes rnd at zero. Constant time.
    pub fn deterministic(params: MlDsaParameters) -> Self {
        Self {
            core: Core::new(params, Deterministic),
            pre_hash: Sha512Digest::new(),
        }
    }
}

impl<R: Randomness> HashMlDsaSigner<R> {
    /// Bouncy Castle's name, such as "ML-DSA-65-WITH-SHA512". Constant time.
    pub fn name(&self) -> alloc::string::String {
        alloc::format!("{}-WITH-SHA512", self.core.params.name())
    }

    /// Takes the key and the context, and drops the message. Constant time.
    fn init_key(&mut self, key: Key, context: Option<&[u8]>) -> Result<(), MlDsaError> {
        self.pre_hash.reset();
        self.core.init(key, context)
    }

    // tr ‖ 1 ‖ |ctx| ‖ ctx ‖ OID ‖ SHA-512(M)
    /// Ends μ with the OID and SHA-512 of the message. Constant time.
    fn finish(&mut self) -> Result<ShakeDigest, MlDsaError> {
        let mut digest = self.core.begin(1)?;
        digest.update(&SHA512_OID);
        let mut hash = [0u8; 64];
        self.pre_hash.do_final(&mut hash);
        digest.update(&hash);
        Ok(digest)
    }
}

impl<R: Randomness> SignerInit<MlDsaPrivateKey> for HashMlDsaSigner<R> {
    type Error = MlDsaError;

    /// Prepares to sign with the private key. Constant time.
    fn init(&mut self, key: &MlDsaPrivateKey) -> Result<(), MlDsaError> {
        self.init_key(Key::Private(alloc::boxed::Box::new(key.clone())), None)
    }
}

impl<R: Randomness> SignerInit<MlDsaPublicKey> for HashMlDsaSigner<R> {
    type Error = MlDsaError;

    /// Prepares to verify with the public key. Constant time.
    fn init(&mut self, key: &MlDsaPublicKey) -> Result<(), MlDsaError> {
        self.init_key(Key::Public(key.clone()), None)
    }
}

impl<R: Randomness> Signer for HashMlDsaSigner<R> {
    type Error = MlDsaError;

    /// The length of a signature in bytes. Constant time.
    fn max_signature_size(&self) -> usize {
        self.core.params.signature_length()
    }

    /// Adds message bytes. Constant time.
    fn update(&mut self, input: &[u8]) -> Result<(), MlDsaError> {
        if self.core.key.is_none() {
            return Err(MlDsaError::NotInitialized);
        }
        self.pre_hash.update(input);
        Ok(())
    }

    /// Signs and starts over. Variable time, as [`MlDsaSigner`] details.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, MlDsaError> {
        let digest = self.finish()?;
        self.core.sign(digest, output)
    }

    /// Verifies and starts over. Variable time: use only on public values.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, MlDsaError> {
        let digest = self.finish()?;
        self.core.verify(digest, signature)
    }

    /// Drops the message and keeps the key. Constant time.
    fn reset(&mut self) {
        self.pre_hash.reset();
    }
}

macro_rules! with_context {
    ($signer:ident) => {
        impl<R: Randomness> SignerInit<ParamsWithContextRef<'_, MlDsaPrivateKey>> for $signer<R> {
            type Error = MlDsaError;

            /// Prepares to sign with the private key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, MlDsaPrivateKey>,
            ) -> Result<(), MlDsaError> {
                let key = Key::Private(alloc::boxed::Box::new(params.params().clone()));
                self.init_key(key, Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextOwned<MlDsaPrivateKey>> for $signer<R> {
            type Error = MlDsaError;

            /// Prepares to sign with the private key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextOwned<MlDsaPrivateKey>,
            ) -> Result<(), MlDsaError> {
                let key = Key::Private(alloc::boxed::Box::new(params.params().clone()));
                self.init_key(key, Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextRef<'_, MlDsaPublicKey>> for $signer<R> {
            type Error = MlDsaError;

            /// Prepares to verify with the public key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, MlDsaPublicKey>,
            ) -> Result<(), MlDsaError> {
                self.init_key(Key::Public(params.params().clone()), Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextOwned<MlDsaPublicKey>> for $signer<R> {
            type Error = MlDsaError;

            /// Prepares to verify with the public key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextOwned<MlDsaPublicKey>,
            ) -> Result<(), MlDsaError> {
                self.init_key(Key::Public(params.params().clone()), Some(params.context()))
            }
        }
    };
}

with_context!(MlDsaSigner);
with_context!(HashMlDsaSigner);
