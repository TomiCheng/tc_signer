use crate::X931SignerError;
use crate::iso_trailers::{self, TRAILER_IMPLICIT};
use core::fmt::Display;
use std::string::ToString;
use std::vec;
use std::vec::Vec;
use tc_asym_cipher::{AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection};
use tc_bigint::{ArrayEncoding, BigUint, PaddedBigUint};
use tc_constant_time::fixed_time_eq;
use tc_digest::Digest;
use tc_rsa::RsaKeyParams;
use tc_signer::{Signer, SignerInit};
use tc_zeroize::Zeroizing;

/// Bouncy Castle's `X931Signer`: RSA signatures of ANSI X9.31-1998. The message is hashed
/// with `D` into H, and the signature block EB = 0x6B ‖ 0xBB… ‖ 0xBA ‖ H ‖ trailer, as long as
/// the modulus, goes to the RSA engine `E`; the signature is the smaller of the result and n
/// less it. The trailer is the ISO/IEC 10118 code of the digest, or the implicit 0xBC.
///
/// An X9.31 modulus is a whole number of bytes; otherwise EB exceeds the modulus and the
/// engine turns the signature down.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::X931Signer;
/// use tc_sha::Sha256Digest;
/// use tc_signer::{Signer, SignerInit};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // The trailer names SHA-256 by its code, 0x34CC.
/// let mut signer = X931Signer::new(RsaEngine::new(), Sha256Digest::default());
/// signer.init(&private_key)?;
/// signer.update(b"hello")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// let mut verifier = X931Signer::new(RsaEngine::new(), Sha256Digest::default());
/// verifier.init(&public_key)?;
/// verifier.update(b"hello")?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct X931Signer<E, D> {
    engine: E,
    digest: D,
    trailer: Option<u16>,
    state: Option<State>,
}

/// The direction and the modulus `init` set.
struct State {
    signing: bool,
    modulus: BigUint,
    length: usize,
}

impl<E, D: Display> X931Signer<E, D> {
    /// Bouncy Castle's `X931Signer(cipher, digest)`: the trailer names the digest by its code,
    /// looked up by the digest's name in [`iso_trailers::trailer`]; for a digest without one,
    /// `init` fails with `NoTrailer`. Variable time: only for public values, as the name is.
    pub fn new(engine: E, digest: D) -> Self {
        let trailer = iso_trailers::trailer(&digest.to_string());
        Self {
            engine,
            digest,
            trailer,
            state: None,
        }
    }
}

impl<E, D> X931Signer<E, D> {
    /// Bouncy Castle's `X931Signer(cipher, digest, true)`: the implicit trailer 0xBC, which
    /// names no digest. Constant time.
    pub fn implicit(engine: E, digest: D) -> Self {
        Self {
            engine,
            digest,
            trailer: Some(TRAILER_IMPLICIT),
            state: None,
        }
    }
}

impl<E, D: Digest> X931Signer<E, D> {
    /// Bouncy Castle's `CreateSignatureBlock`: finishes the message hash and lays out EB.
    /// Constant time as far as the digest is: it branches on lengths alone.
    fn signature_block(&mut self, length: usize, trailer: u16) -> Zeroizing<Vec<u8>> {
        let mut block = Zeroizing::new(vec![0u8; length]);
        let digest_size = self.digest.digest_size();
        let delta = if trailer == TRAILER_IMPLICIT {
            block[length - 1] = TRAILER_IMPLICIT as u8;
            length - digest_size - 1
        } else {
            block[length - 2..].copy_from_slice(&trailer.to_be_bytes());
            length - digest_size - 2
        };
        self.digest.do_final(&mut block[delta..delta + digest_size]);
        block[0] = 0x6b;
        block[1..delta - 1].fill(0xbb);
        block[delta - 1] = 0xba;
        block
    }
}

impl<E, D, P> SignerInit<P> for X931Signer<E, D>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    P: RsaKeyParams<PaddedBigUint> + ?Sized,
{
    type Error = X931SignerError<<E as AsymmetricBlockCipherInit<P>>::Error>;

    /// Bouncy Castle's `Init`: a private key signs and a public key verifies, starting a new
    /// message. Fails with `NoTrailer` for a digest without a code, and with `KeyTooSmall` for
    /// a modulus too short for the fixed parts of EB. A failure leaves the signer
    /// uninitialized. Variable time, branching on the public modulus alone; the engine's
    /// `init` aside.
    fn init(&mut self, params: &P) -> Result<(), Self::Error> {
        self.state = None;
        self.digest.reset();
        let trailer = self.trailer.ok_or(X931SignerError::NoTrailer)?;
        let signing = params.is_private_key();
        let direction = if signing {
            CipherDirection::Encrypt
        } else {
            CipherDirection::Decrypt
        };
        self.engine
            .init(direction, params)
            .map_err(X931SignerError::Cipher)?;
        let modulus = BigUint::from(params.modulus().clone());
        let length = (modulus.bits() as usize).div_ceil(8);
        let trailer_length = if trailer == TRAILER_IMPLICIT { 1 } else { 2 };
        if length < self.digest.digest_size() + trailer_length + 2 {
            return Err(X931SignerError::KeyTooSmall);
        }
        self.state = Some(State {
            signing,
            modulus,
            length,
        });
        Ok(())
    }
}

impl<E, D> Signer for X931Signer<E, D>
where
    E: AsymmetricBlockCipher,
    D: Digest,
{
    type Error = X931SignerError<E::Error>;

    /// The length of the modulus in bytes. Panics before `init`. Constant time.
    fn max_signature_size(&self) -> usize {
        self.state
            .as_ref()
            .expect("the signer is initialized")
            .length
    }

    /// Hashes `input` into the message. Fails before `init`. Constant time as far as the
    /// digest is.
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.state.as_ref().ok_or(X931SignerError::NotInitialized)?;
        self.digest.update(input);
        Ok(())
    }

    /// Bouncy Castle's `GenerateSignature`: the engine raises EB with the private key to t, and
    /// the signature is min(t, n − t), written as long as the modulus. Fails for a public key,
    /// and for an `output` shorter than the modulus, which keeps the message. Constant time as
    /// far as the engine is; taking the smaller value handles only the public signature.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        let (signing, length) = match &self.state {
            Some(state) => (state.signing, state.length),
            None => return Err(X931SignerError::NotInitialized),
        };
        if !signing {
            return Err(X931SignerError::NotForSigning);
        }
        if output.len() < length {
            return Err(X931SignerError::OutputTooShort);
        }
        let trailer = self.trailer.expect("init checked the trailer");
        let block = self.signature_block(length, trailer);
        let mut raw = vec![0u8; self.engine.output_block_size()];
        let written = self
            .engine
            .process_block(&block, &mut raw)
            .map_err(X931SignerError::Cipher)?;
        let modulus = &self.state.as_ref().expect("checked above").modulus;
        let Ok(t) = BigUint::from_be(&raw[..written]);
        let complement = modulus - &t;
        let signature = if complement < t { complement } else { t };
        Ok(write_be(&signature, length, output))
    }

    /// Bouncy Castle's `VerifySignature`: recovers t with the public key, takes t or n − t,
    /// whichever ends in the nibble 12, and compares it with EB recomputed; a signature the
    /// engine turns down does not verify. The message hash is finished first, so a failure
    /// leaves nothing for the next message. Fails for a private key. Variable time: only for
    /// public values, as the signature and the message are; EB is compared without an early
    /// exit.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        let (signing, length) = match &self.state {
            Some(state) => (state.signing, state.length),
            None => return Err(X931SignerError::NotInitialized),
        };
        if signing {
            return Err(X931SignerError::NotForVerifying);
        }
        let trailer = self.trailer.expect("init checked the trailer");
        let expected = self.signature_block(length, trailer);
        let mut raw = vec![0u8; self.engine.output_block_size()];
        let Ok(written) = self.engine.process_block(signature, &mut raw) else {
            return Ok(false);
        };
        let modulus = &self.state.as_ref().expect("checked above").modulus;
        let Ok(t) = BigUint::from_be(&raw[..written]);
        let low_nibble = |value: &BigUint| {
            ArrayEncoding::<u8>::to_be(value)
                .last()
                .map_or(0, |byte| byte & 15)
        };
        let f = if low_nibble(&t) == 12 {
            t
        } else {
            let complement = modulus - &t;
            if low_nibble(&complement) != 12 {
                return Ok(false);
            }
            complement
        };
        let mut actual = vec![0u8; length];
        write_be(&f, length, &mut actual);
        Ok(fixed_time_eq(&expected, &actual))
    }

    /// Drops the message, keeping the key. Constant time.
    fn reset(&mut self) {
        self.digest.reset();
    }
}

/// `value` written big-endian into `length` bytes, zeros in front; returns `length`. Variable
/// time: only for public values, the signature and EB.
fn write_be(value: &BigUint, length: usize, output: &mut [u8]) -> usize {
    let bytes = ArrayEncoding::<u8>::to_be(value);
    let bytes = &bytes[bytes.len().saturating_sub(length)..];
    output[..length].fill(0);
    output[length - bytes.len()..length].copy_from_slice(bytes);
    length
}
