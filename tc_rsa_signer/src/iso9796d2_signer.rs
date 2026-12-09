use crate::Iso9796d2Error;
use crate::iso_trailers::{self, TRAILER_IMPLICIT, trailer_length};
use core::fmt::Display;
use std::string::ToString;
use std::vec;
use std::vec::Vec;
use tc_asym_cipher::{AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection};
use tc_bigint::PaddedBigUint;
use tc_constant_time::fixed_time_eq;
use tc_digest::Digest;
use tc_rsa::RsaKeyParams;
use tc_signer::{Signer, SignerInit, SignerWithRecovery};
use tc_zeroize::{Zeroize, Zeroizing};

/// Bouncy Castle's `Iso9796d2Signer`: RSA signatures with message recovery, scheme 1 of
/// ISO/IEC 9796-2. The front of the message goes into the signature block and is recovered
/// on verification, the whole of it when it is short enough. The block is header ‖ 0xBB… ‖
/// 0xBA ‖ recoverable message ‖ H(message) ‖ trailer, where the trailer is the ISO/IEC 10118
/// code of the digest or the implicit 0xBC.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::Iso9796d2Signer;
/// use tc_sha::Sha256Digest;
/// use tc_signer::{Signer, SignerInit, SignerWithRecovery};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // A short message goes into the signature whole.
/// let mut signer = Iso9796d2Signer::new(RsaEngine::new(), Sha256Digest::default());
/// signer.init(&private_key)?;
/// signer.update(b"a short message")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// // The verifier needs no message; it recovers it from the signature.
/// let mut verifier = Iso9796d2Signer::new(RsaEngine::new(), Sha256Digest::default());
/// verifier.init(&public_key)?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// assert!(verifier.has_full_message());
/// assert_eq!(verifier.recovered_message(), Some(&b"a short message"[..]));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Iso9796d2Signer<E, D> {
    engine: E,
    digest: D,
    trailer: Option<u16>,
    digest_trailer: Option<u16>,
    state: Option<State>,
    buffer: Zeroizing<Vec<u8>>,
    message_length: usize,
    full_message: bool,
    recovered: Option<Vec<u8>>,
    pre: Option<Pre>,
}

/// The direction, the bits of the modulus and the block length `init` set.
#[derive(Clone, Copy)]
struct State {
    signing: bool,
    key_bits: usize,
    block_length: usize,
}

/// Where the recoverable message starts and ends in the block, and whether it is the whole
/// message.
#[derive(Clone, Copy)]
struct Recoverable {
    start: usize,
    end: usize,
    full: bool,
}

/// The signature and block `update_with_recovered_message` opened, kept for
/// `verify_signature`.
struct Pre {
    signature: Vec<u8>,
    block: Zeroizing<Vec<u8>>,
}

impl<E, D: Display> Iso9796d2Signer<E, D> {
    /// Bouncy Castle's `Iso9796d2Signer(cipher, digest)`: the trailer names the digest by its
    /// code, looked up by the digest's name; for a digest without one, `init` fails with
    /// `NoTrailer`. Variable time: only for public values, as the name is.
    pub fn new(engine: E, digest: D) -> Self {
        let digest_trailer = iso_trailers::trailer(&digest.to_string());
        Self::with_trailer(engine, digest, digest_trailer, digest_trailer)
    }

    /// Bouncy Castle's `Iso9796d2Signer(cipher, digest, true)`: the implicit trailer 0xBC.
    /// Verification still takes a signature that names this digest by its code, as Bouncy
    /// Castle does. Variable time: only for public values, as the name is.
    pub fn implicit(engine: E, digest: D) -> Self {
        let digest_trailer = iso_trailers::trailer(&digest.to_string());
        Self::with_trailer(engine, digest, Some(TRAILER_IMPLICIT), digest_trailer)
    }

    /// Builds the signer from the trailer it signs with and the code of its digest. Constant
    /// time.
    fn with_trailer(
        engine: E,
        digest: D,
        trailer: Option<u16>,
        digest_trailer: Option<u16>,
    ) -> Self {
        Self {
            engine,
            digest,
            trailer,
            digest_trailer,
            state: None,
            buffer: Zeroizing::new(Vec::new()),
            message_length: 0,
            full_message: false,
            recovered: None,
            pre: None,
        }
    }
}

impl<E: AsymmetricBlockCipher, D: Digest> Iso9796d2Signer<E, D> {
    /// Drops the message, the recovered message and the signature waiting for verification.
    /// Constant time.
    fn clear(&mut self) {
        self.digest.reset();
        self.message_length = 0;
        self.buffer.zeroize();
        self.recovered = None;
        self.full_message = false;
        self.pre = None;
    }

    /// Ends a verified message, dropping the message and its hash. Constant time.
    fn end_message(&mut self) {
        self.digest.reset();
        self.message_length = 0;
        self.buffer.zeroize();
    }

    /// Ends the message of a failed verification and returns `false`. Constant time.
    fn fail(&mut self) -> bool {
        self.end_message();
        false
    }

    /// Parses the block: checks the header and the trailer, and returns where the recoverable
    /// message starts and ends and whether it is whole, or `None` for a malformed block.
    /// Variable time: only for public values, as the block of a public signature is.
    fn parse(&self, block: &[u8]) -> Result<Option<Recoverable>, Iso9796d2Error<E::Error>> {
        let length = block.len();
        if length < 2 || block[0] & 0xC0 != 0x40 || block[length - 1] & 0x0F != 0x0C {
            return Ok(None);
        }
        let delta = trailer_length(block, self.digest_trailer)?;
        let start = block
            .iter()
            .position(|byte| byte & 0x0F == 0x0A)
            .unwrap_or(length)
            + 1;
        let Some(end) = (length - delta).checked_sub(self.digest.digest_size()) else {
            return Ok(None);
        };
        if start >= end {
            return Ok(None);
        }
        Ok(Some(Recoverable {
            start,
            end,
            full: block[0] & 0x20 == 0,
        }))
    }

    /// Bouncy Castle's `IsSameAs`: whether the front of the message given matches the
    /// recovered one, compared without an early exit. Variable time: only for public values,
    /// as the lengths are.
    fn is_same_as(&self, recovered: &[u8]) -> bool {
        let length = if self.message_length > self.buffer.len() {
            if self.buffer.len() > recovered.len() {
                return false;
            }
            self.buffer.len()
        } else {
            if self.message_length != recovered.len() {
                return false;
            }
            recovered.len()
        };
        fixed_time_eq(&self.buffer[..length], &recovered[..length])
    }

    /// The state, initialized for verification. Constant time.
    fn verifying(&self) -> Result<State, Iso9796d2Error<E::Error>> {
        let state = self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        if state.signing {
            return Err(Iso9796d2Error::NotForVerifying);
        }
        Ok(state)
    }
}

impl<E, D, P> SignerInit<P> for Iso9796d2Signer<E, D>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    P: RsaKeyParams<PaddedBigUint> + ?Sized,
{
    type Error = Iso9796d2Error<<E as AsymmetricBlockCipherInit<P>>::Error>;

    /// Bouncy Castle's `Init`: a private key signs and a public key verifies, dropping any
    /// message before. Fails with `NoTrailer` for a digest without a code, and with
    /// `KeyTooSmall` for a modulus too short for the hash and the trailer. A failure leaves the
    /// signer uninitialized. Variable time, branching on the public modulus alone; the engine's
    /// `init` aside.
    fn init(&mut self, params: &P) -> Result<(), Self::Error> {
        self.state = None;
        let trailer = self.trailer.ok_or(Iso9796d2Error::NoTrailer)?;
        let signing = params.is_private_key();
        let direction = if signing {
            CipherDirection::Encrypt
        } else {
            CipherDirection::Decrypt
        };
        self.engine
            .init(direction, params)
            .map_err(Iso9796d2Error::Cipher)?;
        let key_bits = params.modulus().bits() as usize;
        let block_length = key_bits.div_ceil(8);
        let trailer_length = if trailer == TRAILER_IMPLICIT { 1 } else { 2 };
        let buffer_length = block_length
            .checked_sub(self.digest.digest_size() + 1 + trailer_length)
            .ok_or(Iso9796d2Error::KeyTooSmall)?;
        self.buffer = Zeroizing::new(vec![0; buffer_length]);
        self.digest.reset();
        self.message_length = 0;
        self.recovered = None;
        self.full_message = false;
        self.pre = None;
        self.state = Some(State {
            signing,
            key_bits,
            block_length,
        });
        Ok(())
    }
}

impl<E, D> Signer for Iso9796d2Signer<E, D>
where
    E: AsymmetricBlockCipher,
    D: Digest,
{
    type Error = Iso9796d2Error<E::Error>;

    /// The length of the modulus in bytes. Panics before `init`. Constant time.
    fn max_signature_size(&self) -> usize {
        self.state.expect("the signer is initialized");
        self.engine.output_block_size()
    }

    /// Hashes `input`, and keeps as much of the front of the message as the signature holds.
    /// Fails before `init`. Constant time as far as the digest is: it branches and copies by
    /// lengths alone.
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        self.digest.update(input);
        let start = self.message_length.min(self.buffer.len());
        let stored = (self.buffer.len() - start).min(input.len());
        self.buffer[start..start + stored].copy_from_slice(&input[..stored]);
        self.message_length += input.len();
        Ok(())
    }

    /// Bouncy Castle's `GenerateSignature`: the whole message goes into the block if it fits
    /// (header 0x40), and its front otherwise (header 0x60), raised with the private key. Fails
    /// for a public key. Constant time as far as the engine is: the encoding branches and
    /// copies by lengths alone.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        let state = self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        if !state.signing {
            return Err(Iso9796d2Error::NotForSigning);
        }
        let trailer = self.trailer.expect("init checked the trailer");
        let digest_size = self.digest.digest_size();
        let length = state.block_length;
        let mut block = Zeroizing::new(vec![0u8; length]);
        let (trailer_bits, mut delta) = if trailer == TRAILER_IMPLICIT {
            block[length - 1] = TRAILER_IMPLICIT as u8;
            (8, length - digest_size - 1)
        } else {
            block[length - 2..].copy_from_slice(&trailer.to_be_bytes());
            (16, length - digest_size - 2)
        };
        self.digest.do_final(&mut block[delta..delta + digest_size]);

        let message_length = self.message_length;
        let excess = ((digest_size + message_length) * 8 + trailer_bits + 4) as isize
            - state.key_bits as isize;
        let header = if excess > 0 {
            let recoverable = message_length
                .checked_sub((excess as usize).div_ceil(8))
                .ok_or(Iso9796d2Error::KeyTooSmall)?;
            delta -= recoverable;
            block[delta..delta + recoverable].copy_from_slice(&self.buffer[..recoverable]);
            0x60
        } else {
            delta -= message_length;
            block[delta..delta + message_length].copy_from_slice(&self.buffer[..message_length]);
            0x40
        };
        if delta > 1 {
            block[1..delta - 1].fill(0xbb);
            block[delta - 1] = 0xba;
            block[0] = 0x0b | header;
        } else {
            block[0] = 0x0a | header;
        }
        let result = self
            .engine
            .process_block(&block, output)
            .map_err(Iso9796d2Error::Cipher);
        self.message_length = 0;
        self.buffer.zeroize();
        result
    }

    /// Bouncy Castle's `VerifySignature`: recovers the block with the public key, or takes the
    /// one `update_with_recovered_message` opened, checks the header, the trailer and the
    /// hash, and then the front of the message given; a signature the engine turns down or a
    /// malformed block does not verify. A trailer naming another digest is an error, as in
    /// Bouncy Castle, but the message ends first. Variable time: only for public values, as the
    /// signature and the message are; the hash is compared without an early exit.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        self.verifying()?;
        if self
            .pre
            .as_ref()
            .is_some_and(|pre| pre.signature != signature)
        {
            return Err(Iso9796d2Error::DifferentSignature);
        }
        let block = match self.pre.take() {
            Some(pre) => pre.block,
            None => {
                let mut raw = Zeroizing::new(vec![0u8; self.engine.output_block_size()]);
                let Ok(written) = self.engine.process_block(signature, &mut raw) else {
                    return Ok(self.fail());
                };
                raw.truncate(written);
                raw
            }
        };
        let parsed = self.parse(&block).inspect_err(|_| self.end_message());
        let Some(Recoverable { start, end, full }) = parsed? else {
            return Ok(self.fail());
        };
        self.full_message = full;
        let digest_size = self.digest.digest_size();
        let mut hash = vec![0u8; digest_size];
        if full {
            if self.message_length > end - start {
                return Ok(self.fail());
            }
            self.digest.reset();
            self.digest.update(&block[start..end]);
        }
        self.digest.do_final(&mut hash);
        if !fixed_time_eq(&hash, &block[end..end + digest_size]) {
            return Ok(self.fail());
        }
        let recovered = block[start..end].to_vec();
        let same = self.message_length == 0 || self.is_same_as(&recovered);
        self.recovered = Some(recovered);
        if !same {
            return Ok(self.fail());
        }
        self.end_message();
        Ok(true)
    }

    /// Drops the message, the recovered message and the signature waiting for verification,
    /// keeping the key. Constant time.
    fn reset(&mut self) {
        self.clear();
    }
}

impl<E, D> SignerWithRecovery for Iso9796d2Signer<E, D>
where
    E: AsymmetricBlockCipher,
    D: Digest,
{
    /// Whether the last verification recovered the whole message. Constant time.
    fn has_full_message(&self) -> bool {
        self.full_message
    }

    /// The message the last verification or `update_with_recovered_message` recovered.
    /// Constant time.
    fn recovered_message(&self) -> Option<&[u8]> {
        self.recovered.as_deref()
    }

    /// Bouncy Castle's `UpdateWithRecoveredMessage`: opens the block with the public key and
    /// hashes the recoverable message, so that `update` needs only the rest of the message.
    /// Fails with the engine's error for a signature it turns down, and with
    /// `MalformedSignature` for a malformed block. Variable time: only for public values, as
    /// the signature is.
    fn update_with_recovered_message(&mut self, signature: &[u8]) -> Result<(), Self::Error> {
        self.verifying()?;
        let mut block = Zeroizing::new(vec![0u8; self.engine.output_block_size()]);
        let written = self
            .engine
            .process_block(signature, &mut block)
            .map_err(Iso9796d2Error::Cipher)?;
        block.truncate(written);
        let Recoverable { start, end, full } = self
            .parse(&block)?
            .ok_or(Iso9796d2Error::MalformedSignature)?;
        let recovered = block[start..end].to_vec();
        self.digest.update(&recovered);
        self.message_length = recovered.len();
        let stored = recovered.len().min(self.buffer.len());
        self.buffer[..stored].copy_from_slice(&recovered[..stored]);
        self.full_message = full;
        self.recovered = Some(recovered);
        self.pre = Some(Pre {
            signature: signature.to_vec(),
            block,
        });
        Ok(())
    }
}
