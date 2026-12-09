use std::vec;
use std::vec::Vec;

use tc_asym_cipher::{
    AsymmetricBlockCipher, AsymmetricBlockCipherInit, AsymmetricKeyParams, CipherDirection,
};
use tc_constant_time::fixed_time_eq;
use tc_digest::Digest;
use tc_signer::{Signer, SignerInit};
use tc_zeroize::Zeroizing;

use crate::GenericSignerError;

/// Bouncy Castle's `GenericSigner`: the message, hashed with `D`, goes to the asymmetric block
/// cipher `E` as it is, with no structure around it. Bouncy Castle uses it only for
/// `NONEwithRSA`, with `E` a `Pkcs1Encoding` over the RSA engine and `D` a `NullDigest`, so
/// that it signs the bytes the caller gives, such as a `DigestInfo` already built.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_asym_encoding::Pkcs1Encoding;
/// use tc_digest::util::NullDigest;
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::GenericSigner;
/// use tc_signer::{Signer, SignerInit};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // NONEwithRSA: the hash is computed elsewhere, and only signed here.
/// let hash = [0x5a; 32];
/// let encoding = || Pkcs1Encoding::from_parts(RsaEngine::new(), rand::rng());
/// let mut signer = GenericSigner::new(encoding(), NullDigest::new());
/// signer.init(&private_key)?;
/// signer.update(&hash)?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// let mut verifier = GenericSigner::new(encoding(), NullDigest::new());
/// verifier.init(&public_key)?;
/// verifier.update(&hash)?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct GenericSigner<E, D> {
    engine: E,
    digest: D,
    signing: Option<bool>,
    exact_verification: bool,
}

impl<E, D> GenericSigner<E, D> {
    /// Bouncy Castle's `GenericSigner(engine, digest)`, to be initialized. Constant time.
    pub fn new(engine: E, digest: D) -> Self {
        Self {
            engine,
            digest,
            signing: None,
            exact_verification: false,
        }
    }

    /// Verification compares the decoded block with the hash byte for byte, leading zeros
    /// included, for an encoding that keeps its whole input, such as PKCS#1 v1.5. Constant
    /// time.
    pub fn with_exact_verification(mut self) -> Self {
        self.exact_verification = true;
        self
    }
}

impl<E, D: Digest> GenericSigner<E, D> {
    /// Finishes the hash, starting a new message. Constant time as far as the digest is.
    fn finish_hash(&mut self) -> Zeroizing<Vec<u8>> {
        let mut hash = Zeroizing::new(vec![0; self.digest.digest_size()]);
        self.digest.do_final(&mut hash);
        hash
    }
}

impl<E, D, P> SignerInit<P> for GenericSigner<E, D>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    P: AsymmetricKeyParams + ?Sized,
{
    type Error = GenericSignerError<<E as AsymmetricBlockCipherInit<P>>::Error>;

    /// Bouncy Castle's `Init`: a private key signs and a public key verifies, starting a new
    /// message. Fails with the engine's error, which leaves the signer uninitialized. Constant
    /// time, the engine's `init` aside.
    fn init(&mut self, params: &P) -> Result<(), Self::Error> {
        self.signing = None;
        self.digest.reset();
        let signing = params.is_private_key();
        let direction = if signing {
            CipherDirection::Encrypt
        } else {
            CipherDirection::Decrypt
        };
        self.engine
            .init(direction, params)
            .map_err(GenericSignerError::Cipher)?;
        self.signing = Some(signing);
        Ok(())
    }
}

impl<E: AsymmetricBlockCipher, D: Digest> Signer for GenericSigner<E, D> {
    type Error = GenericSignerError<E::Error>;

    /// The engine's output block size when signing, and its input block size when verifying.
    /// Panics before `init`, as `Signer` allows. Constant time.
    fn max_signature_size(&self) -> usize {
        if self.signing.expect("the signer is initialized") {
            self.engine.output_block_size()
        } else {
            self.engine.input_block_size()
        }
    }

    /// Hashes `input`; fails with `NotInitialized` before `init`. Constant time as far as the
    /// digest is.
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.signing.ok_or(GenericSignerError::NotInitialized)?;
        self.digest.update(input);
        Ok(())
    }

    /// Bouncy Castle's `GenerateSignature`: the engine writes the hash into `output`. Fails
    /// with `NotForSigning` for a public key and with the engine's error; an output shorter
    /// than the engine's block fails with `OutputTooShort` and keeps the message to try again.
    /// Constant time, the engine aside.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        match self.signing {
            None => return Err(GenericSignerError::NotInitialized),
            Some(false) => return Err(GenericSignerError::NotForSigning),
            Some(true) => {}
        }
        if output.len() < self.engine.output_block_size() {
            return Err(GenericSignerError::OutputTooShort);
        }
        let hash = self.finish_hash();
        self.engine
            .process_block(&hash, output)
            .map_err(GenericSignerError::Cipher)
    }

    /// Bouncy Castle's `VerifySignature`: the engine opens the signature, and the result and
    /// the hash, padded to the same width, are compared with `fixed_time_eq`; with exact
    /// verification they are compared as they are. Bouncy Castle's engine drops leading zeros
    /// when it decrypts, so its output can only be shorter than the hash; the RSA engine of
    /// `tc_rsa` keeps them, so its output can be longer, and both sides are padded. A signature
    /// the engine turns down is `false`; the hash is finished first, so a failure leaves
    /// nothing for the next message. Fails with `NotForVerifying` for a private key. Variable
    /// time: only for public values, as the signature and the message are.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        match self.signing {
            None => return Err(GenericSignerError::NotInitialized),
            Some(true) => return Err(GenericSignerError::NotForVerifying),
            Some(false) => {}
        }
        let hash = self.finish_hash();
        let mut block = Zeroizing::new(vec![0; self.engine.output_block_size()]);
        let Ok(length) = self.engine.process_block(signature, &mut block) else {
            return Ok(false);
        };
        let decoded = &block[..length];
        if self.exact_verification {
            return Ok(fixed_time_eq(decoded, &hash));
        }
        Ok(fixed_time_eq(
            &left_padded(decoded, hash.len()),
            &left_padded(&hash, decoded.len()),
        ))
    }

    /// Bouncy Castle's `Reset`: starts a new message, keeping the key. Constant time.
    fn reset(&mut self) {
        self.digest.reset();
    }
}

/// `bytes` with zeros in front to at least `width` bytes, the same number. Variable time, in
/// public lengths alone.
fn left_padded(bytes: &[u8], width: usize) -> Vec<u8> {
    let mut padded = vec![0; width.max(bytes.len())];
    let start = padded.len() - bytes.len();
    padded[start..].copy_from_slice(bytes);
    padded
}
