use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use rand_core::CryptoRng;
use tc_digest::{Digest, Xof};
use tc_keccak::ShakeDigest;
use tc_sha::{Sha256Digest, Sha512Digest};
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, Signer, SignerInit};
use tc_zeroize::Zeroize;

use crate::params::Family;
use crate::{SlhDsaError, SlhDsaParameters, SlhDsaPrivateKey, SlhDsaPublicKey, engine};

/// Deterministic signing that draws no randomness, Bouncy Castle's `deterministic = true`:
/// opt_rand is PK.seed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Deterministic;

mod sealed {
    pub trait Randomness {
        /// Fills opt_rand, or returns false to have PK.seed used. Constant time.
        fn fill(&mut self, opt_rand: &mut [u8]) -> bool;
    }
}

use sealed::Randomness;

impl<R: CryptoRng> Randomness for R {
    /// Draws opt_rand from the random source. Constant time.
    fn fill(&mut self, opt_rand: &mut [u8]) -> bool {
        self.fill_bytes(opt_rand);
        true
    }
}

impl Randomness for Deterministic {
    /// Returns false, so PK.seed is used. Constant time.
    fn fill(&mut self, _: &mut [u8]) -> bool {
        false
    }
}

enum Key {
    Private(Box<SlhDsaPrivateKey>),
    Public(SlhDsaPublicKey),
}

impl Key {
    /// The key's parameter set. Constant time.
    fn params(&self) -> SlhDsaParameters {
        match self {
            Self::Private(key) => key.params(),
            Self::Public(key) => key.params(),
        }
    }
}

/// What both signers share: the parameter set, the randomness, the context, the key and M′.
/// SLH-DSA reads the message twice, so it is kept whole in memory, as Bouncy Castle does.
struct Core<R> {
    params: SlhDsaParameters,
    rng: R,
    context: Vec<u8>,
    key: Option<Key>,
    buffer: Vec<u8>,
    prefix: usize,
}

impl<R: Randomness> Core<R> {
    /// Not yet initialized. Constant time.
    fn new(params: SlhDsaParameters, rng: R) -> Self {
        Self {
            params,
            rng,
            context: Vec::new(),
            key: None,
            buffer: Vec::new(),
            prefix: 0,
        }
    }

    /// Takes the key and starts M′ with domain ‖ |ctx| ‖ ctx, and an OID for HashSLH-DSA. A
    /// context replaces the current one; a failed init clears the key and keeps the context.
    /// Constant time.
    fn init(
        &mut self,
        key: Key,
        context: Option<&[u8]>,
        domain: u8,
        oid: &[u8],
    ) -> Result<(), SlhDsaError> {
        self.key = None;
        self.buffer.clear();
        if key.params() != self.params {
            return Err(SlhDsaError::ParameterMismatch);
        }
        if context.is_some_and(|context| context.len() > 255) {
            return Err(SlhDsaError::ContextTooLong);
        }
        match &key {
            Key::Private(key) => key.validate()?,
            Key::Public(key) => key.validate()?,
        }
        if let Some(context) = context {
            self.context = context.to_vec();
        }
        self.key = Some(key);
        self.buffer.push(domain);
        self.buffer.push(self.context.len() as u8);
        self.buffer.extend_from_slice(&self.context);
        self.buffer.extend_from_slice(oid);
        self.prefix = self.buffer.len();
        Ok(())
    }

    /// Wipes the message and keeps the prefix of M′. Constant time.
    fn reset(&mut self) {
        self.buffer[self.prefix..].zeroize();
        self.buffer.truncate(self.prefix);
    }

    /// Signs M′ into `output`. Constant time in the secret, as [`SlhDsaSigner`] details.
    fn sign(&mut self, output: &mut [u8]) -> Result<usize, SlhDsaError> {
        let key = match &self.key {
            None => return Err(SlhDsaError::NotInitialized),
            Some(Key::Public(_)) => return Err(SlhDsaError::NotForSigning),
            Some(Key::Private(key)) => key,
        };
        let length = self.params.signature_length();
        let output = output
            .get_mut(..length)
            .ok_or(SlhDsaError::OutputTooShort)?;
        let n = self.params.n();
        let mut opt_rand = [0u8; 32];
        if !self.rng.fill(&mut opt_rand[..n]) {
            opt_rand[..n].copy_from_slice(key.pk_seed());
        }
        engine::sign(key, &self.buffer, &opt_rand[..n], output);
        opt_rand.zeroize();
        self.reset();
        Ok(length)
    }

    /// Verifies the signature of M′. Variable time: use only on public values.
    fn verify(&mut self, signature: &[u8]) -> Result<bool, SlhDsaError> {
        let key = match &self.key {
            None => return Err(SlhDsaError::NotInitialized),
            Some(Key::Private(_)) => return Err(SlhDsaError::NotForVerification),
            Some(Key::Public(key)) => key,
        };
        let result = engine::verify(key, &self.buffer, signature);
        self.reset();
        Ok(result)
    }
}

/// Bouncy Castle's `SlhDsaSigner`: pure SLH-DSA, slh_sign and slh_verify of FIPS 205. It signs
/// with the private key and verifies with the public key; `R` is the random source of hedged
/// signing, or [`Deterministic`].
///
/// Signing is constant time in SK.seed and SK.prf: it only hashes, and the message digest,
/// which is public, decides the tree nodes it visits. Verifying is variable time and handles
/// only public values.
pub struct SlhDsaSigner<R> {
    core: Core<R>,
}

impl<R: CryptoRng> SlhDsaSigner<R> {
    /// Draws each signature's opt_rand from `rng`, Bouncy Castle's `deterministic = false`.
    /// Constant time.
    pub fn new(params: SlhDsaParameters, rng: R) -> Self {
        Self {
            core: Core::new(params, rng),
        }
    }
}

impl SlhDsaSigner<Deterministic> {
    /// Takes PK.seed as opt_rand, Bouncy Castle's `deterministic = true`. Constant time.
    pub fn deterministic(params: SlhDsaParameters) -> Self {
        Self {
            core: Core::new(params, Deterministic),
        }
    }
}

impl<R: Randomness> SlhDsaSigner<R> {
    /// Takes the key and the context. Constant time.
    fn init_key(&mut self, key: Key, context: Option<&[u8]>) -> Result<(), SlhDsaError> {
        self.core.init(key, context, 0, &[])
    }
}

impl<R: Randomness> SignerInit<SlhDsaPrivateKey> for SlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// Prepares to sign with the private key. `ParameterMismatch` for another parameter set.
    /// Constant time.
    fn init(&mut self, key: &SlhDsaPrivateKey) -> Result<(), SlhDsaError> {
        self.init_key(Key::Private(Box::new(key.clone())), None)
    }
}

impl<R: Randomness> SignerInit<SlhDsaPublicKey> for SlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// Prepares to verify with the public key. `ParameterMismatch` for another parameter set.
    /// Constant time.
    fn init(&mut self, key: &SlhDsaPublicKey) -> Result<(), SlhDsaError> {
        self.init_key(Key::Public(key.clone()), None)
    }
}

impl<R: Randomness> Signer for SlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// The length of a signature in bytes. Constant time.
    fn max_signature_size(&self) -> usize {
        self.core.params.signature_length()
    }

    /// Appends message bytes to M′. Constant time.
    fn update(&mut self, input: &[u8]) -> Result<(), SlhDsaError> {
        if self.core.key.is_none() {
            return Err(SlhDsaError::NotInitialized);
        }
        self.core.buffer.extend_from_slice(input);
        Ok(())
    }

    /// Signs and starts over. Constant time in the secret, as the type's documentation details.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, SlhDsaError> {
        self.core.sign(output)
    }

    /// Verifies and starts over. Variable time: use only on public values.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, SlhDsaError> {
        self.core.verify(signature)
    }

    /// Drops the message and keeps the key. Constant time.
    fn reset(&mut self) {
        if self.core.key.is_some() {
            self.core.reset();
        }
    }
}

/// The DER of the OIDs under 2.16.840.1.101.3.4.2. Constant time.
fn hash_oid(last: u8) -> [u8; 11] {
    [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
    ]
}

#[derive(Clone)]
enum PreHash {
    Sha256(Sha256Digest),
    Sha512(Sha512Digest),
    Shake128(ShakeDigest),
    Shake256(ShakeDigest),
}

impl PreHash {
    /// The pre-hash Bouncy Castle pairs with `params`: SHA-256 or SHAKE128 for n = 16, SHA-512 or
    /// SHAKE256 above. Constant time.
    fn for_params(params: SlhDsaParameters) -> Self {
        match (params.family(), params.n() == 16) {
            (Family::Sha2, true) => Self::Sha256(Sha256Digest::new()),
            (Family::Sha2, false) => Self::Sha512(Sha512Digest::new()),
            (Family::Shake, true) => Self::Shake128(ShakeDigest::new(128)),
            (Family::Shake, false) => Self::Shake256(ShakeDigest::new(256)),
        }
    }

    /// The DER of the pre-hash's OID. Constant time.
    fn oid(&self) -> [u8; 11] {
        hash_oid(match self {
            Self::Sha256(_) => 0x01,
            Self::Sha512(_) => 0x03,
            Self::Shake128(_) => 0x0b,
            Self::Shake256(_) => 0x0c,
        })
    }

    /// The pre-hash's name in Bouncy Castle's signer names. Constant time.
    fn name(&self) -> &'static str {
        match self {
            Self::Sha256(_) => "SHA256",
            Self::Sha512(_) => "SHA512",
            Self::Shake128(_) => "SHAKE128",
            Self::Shake256(_) => "SHAKE256",
        }
    }

    /// Adds message bytes. Constant time.
    fn update(&mut self, input: &[u8]) {
        match self {
            Self::Sha256(digest) => digest.update(input),
            Self::Sha512(digest) => digest.update(input),
            Self::Shake128(digest) | Self::Shake256(digest) => digest.update(input),
        }
    }

    /// Drops the message. Constant time.
    fn reset(&mut self) {
        match self {
            Self::Sha256(digest) => digest.reset(),
            Self::Sha512(digest) => digest.reset(),
            Self::Shake128(digest) | Self::Shake256(digest) => digest.reset(),
        }
    }

    /// The message's hash, resetting the pre-hash. Constant time.
    fn finish(&mut self) -> Vec<u8> {
        match self {
            Self::Sha256(digest) => {
                let mut out = vec![0u8; 32];
                digest.do_final(&mut out);
                out
            }
            Self::Sha512(digest) => {
                let mut out = vec![0u8; 64];
                digest.do_final(&mut out);
                out
            }
            Self::Shake128(digest) => {
                let mut out = vec![0u8; 32];
                digest.output_final(&mut out);
                out
            }
            Self::Shake256(digest) => {
                let mut out = vec![0u8; 64];
                digest.output_final(&mut out);
                out
            }
        }
    }
}

/// Bouncy Castle's `HashSlhDsaSigner`: HashSLH-DSA, which first hashes the message, pairing
/// the hash as Bouncy Castle does: SHA-256 for the 128-bit SHA2 sets and SHA-512 for the
/// others, SHAKE128 for the 128-bit SHAKE sets and SHAKE256 for the others. Its timing is that
/// of [`SlhDsaSigner`].
pub struct HashSlhDsaSigner<R> {
    core: Core<R>,
    pre_hash: PreHash,
}

impl<R: CryptoRng> HashSlhDsaSigner<R> {
    /// Draws each signature's opt_rand from `rng`. Constant time.
    pub fn new(params: SlhDsaParameters, rng: R) -> Self {
        Self {
            core: Core::new(params, rng),
            pre_hash: PreHash::for_params(params),
        }
    }
}

impl HashSlhDsaSigner<Deterministic> {
    /// Takes PK.seed as opt_rand. Constant time.
    pub fn deterministic(params: SlhDsaParameters) -> Self {
        Self {
            core: Core::new(params, Deterministic),
            pre_hash: PreHash::for_params(params),
        }
    }
}

impl<R: Randomness> HashSlhDsaSigner<R> {
    /// Bouncy Castle's name, such as "SLH-DSA-SHA2-128s-WITH-SHA256". Constant time.
    pub fn name(&self) -> alloc::string::String {
        alloc::format!("{}-WITH-{}", self.core.params.name(), self.pre_hash.name())
    }

    /// Takes the key and the context, and drops the message. Constant time.
    fn init_key(&mut self, key: Key, context: Option<&[u8]>) -> Result<(), SlhDsaError> {
        self.pre_hash.reset();
        let oid = self.pre_hash.oid();
        self.core.init(key, context, 1, &oid)
    }

    /// Appends the message's hash to M′. Constant time.
    fn finish(&mut self) -> Result<(), SlhDsaError> {
        if self.core.key.is_none() {
            return Err(SlhDsaError::NotInitialized);
        }
        let hash = self.pre_hash.finish();
        self.core.buffer.truncate(self.core.prefix);
        self.core.buffer.extend_from_slice(&hash);
        Ok(())
    }
}

impl<R: Randomness> SignerInit<SlhDsaPrivateKey> for HashSlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// Prepares to sign with the private key. Constant time.
    fn init(&mut self, key: &SlhDsaPrivateKey) -> Result<(), SlhDsaError> {
        self.init_key(Key::Private(Box::new(key.clone())), None)
    }
}

impl<R: Randomness> SignerInit<SlhDsaPublicKey> for HashSlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// Prepares to verify with the public key. Constant time.
    fn init(&mut self, key: &SlhDsaPublicKey) -> Result<(), SlhDsaError> {
        self.init_key(Key::Public(key.clone()), None)
    }
}

impl<R: Randomness> Signer for HashSlhDsaSigner<R> {
    type Error = SlhDsaError;

    /// The length of a signature in bytes. Constant time.
    fn max_signature_size(&self) -> usize {
        self.core.params.signature_length()
    }

    /// Adds message bytes. Constant time.
    fn update(&mut self, input: &[u8]) -> Result<(), SlhDsaError> {
        if self.core.key.is_none() {
            return Err(SlhDsaError::NotInitialized);
        }
        self.pre_hash.update(input);
        Ok(())
    }

    /// Signs and starts over. Constant time in the secret, as [`SlhDsaSigner`] details.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, SlhDsaError> {
        self.finish()?;
        self.core.sign(output)
    }

    /// Verifies and starts over. Variable time: use only on public values.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, SlhDsaError> {
        self.finish()?;
        self.core.verify(signature)
    }

    /// Drops the message and keeps the key. Constant time.
    fn reset(&mut self) {
        self.pre_hash.reset();
    }
}

macro_rules! with_context {
    ($signer:ident) => {
        impl<R: Randomness> SignerInit<ParamsWithContextRef<'_, SlhDsaPrivateKey>> for $signer<R> {
            type Error = SlhDsaError;

            /// Prepares to sign with the private key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, SlhDsaPrivateKey>,
            ) -> Result<(), SlhDsaError> {
                let key = Key::Private(Box::new(params.params().clone()));
                self.init_key(key, Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextOwned<SlhDsaPrivateKey>> for $signer<R> {
            type Error = SlhDsaError;

            /// Prepares to sign with the private key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextOwned<SlhDsaPrivateKey>,
            ) -> Result<(), SlhDsaError> {
                let key = Key::Private(Box::new(params.params().clone()));
                self.init_key(key, Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextRef<'_, SlhDsaPublicKey>> for $signer<R> {
            type Error = SlhDsaError;

            /// Prepares to verify with the public key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextRef<'_, SlhDsaPublicKey>,
            ) -> Result<(), SlhDsaError> {
                self.init_key(Key::Public(params.params().clone()), Some(params.context()))
            }
        }

        impl<R: Randomness> SignerInit<ParamsWithContextOwned<SlhDsaPublicKey>> for $signer<R> {
            type Error = SlhDsaError;

            /// Prepares to verify with the public key and a context, Bouncy Castle's
            /// `ParametersWithContext`; the context replaces the current one. `ContextTooLong` past
            /// 255 bytes. Constant time.
            fn init(
                &mut self,
                params: &ParamsWithContextOwned<SlhDsaPublicKey>,
            ) -> Result<(), SlhDsaError> {
                self.init_key(Key::Public(params.params().clone()), Some(params.context()))
            }
        }
    };
}

with_context!(SlhDsaSigner);
with_context!(HashSlhDsaSigner);
