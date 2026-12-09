use crate::iso_trailers::{self, TRAILER_IMPLICIT, trailer_length};
use crate::{Iso9796d2Error, MaskGenerator, Mgf1};
use core::fmt::Display;
use rand_core::CryptoRng;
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

/// Bouncy Castle's `Iso9796d2PssSigner`: RSA signatures with message recovery and a salt,
/// schemes 2 and 3 of ISO/IEC 9796-2. The front of the message, M1, goes into the block, and
/// the rest, M2, only by its hash: H = Hash(len(M1) ‖ M1 ‖ Hash(M2) ‖ salt), and the block is
/// 0x00… ‖ 0x01 ‖ M1 ‖ salt masked by MGF1(H), followed by H and the trailer. A salt of length
/// 0 makes it scheme 3.
///
/// Unlike Bouncy Castle, verification compares the M1 given with the one recovered. Bouncy
/// Castle writes the recovered M1 over the one given before it compares them, so a changed M1
/// verifies all the same.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::Iso9796d2PssSigner;
/// use tc_sha::Sha256Digest;
/// use tc_signer::{Signer, SignerInit, SignerWithRecovery};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// let mut signer = Iso9796d2PssSigner::new(RsaEngine::new(), Sha256Digest::default(), 20, rand::rng());
/// signer.init(&private_key)?;
/// signer.update(b"challenge")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// let mut verifier = Iso9796d2PssSigner::new(RsaEngine::new(), Sha256Digest::default(), 20, rand::rng());
/// verifier.init(&public_key)?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// assert_eq!(verifier.recovered_message(), Some(&b"challenge"[..]));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Iso9796d2PssSigner<E, D, R> {
    engine: E,
    digest: D,
    mask: Mgf1<D>,
    rng: R,
    salt_length: usize,
    salt: Option<Vec<u8>>,
    trailer: Option<u16>,
    digest_trailer: Option<u16>,
    state: Option<State>,
    buffer: Zeroizing<Vec<u8>>,
    message_length: usize,
    full_message: bool,
    recovered: Option<Vec<u8>>,
    pre: Option<Pre>,
}

/// The direction and the block length `init` set.
#[derive(Clone, Copy)]
struct State {
    signing: bool,
    block_length: usize,
}

/// The signature and block `update_with_recovered_message` opened, where the message starts,
/// and the length of the trailer.
struct Pre {
    signature: Vec<u8>,
    block: Zeroizing<Vec<u8>>,
    start: usize,
    trailer_length: usize,
}

impl<E, D: Digest + Clone + Display, R> Iso9796d2PssSigner<E, D, R> {
    /// Bouncy Castle's `Iso9796d2PssSigner(cipher, digest, saltLength)`: the trailer names the
    /// digest by its code, looked up by name; for a digest without one, `init` fails with
    /// `NoTrailer`. The salt is drawn from `rng`. Variable time: only for public values, as the
    /// name is.
    pub fn new(engine: E, digest: D, salt_length: usize, rng: R) -> Self {
        let digest_trailer = iso_trailers::trailer(&digest.to_string());
        Self::with_trailer(
            engine,
            digest,
            salt_length,
            rng,
            digest_trailer,
            digest_trailer,
        )
    }

    /// Bouncy Castle's `Iso9796d2PssSigner(cipher, digest, saltLength, true)`: the implicit
    /// trailer 0xBC. Verification still takes a signature that names this digest by its code,
    /// as Bouncy Castle does. Variable time: only for public values, as the name is.
    pub fn implicit(engine: E, digest: D, salt_length: usize, rng: R) -> Self {
        let digest_trailer = iso_trailers::trailer(&digest.to_string());
        Self::with_trailer(
            engine,
            digest,
            salt_length,
            rng,
            Some(TRAILER_IMPLICIT),
            digest_trailer,
        )
    }

    /// Builds the signer from the trailer it signs with and the code of its digest; MGF1 uses
    /// the same digest. Constant time.
    fn with_trailer(
        engine: E,
        digest: D,
        salt_length: usize,
        rng: R,
        trailer: Option<u16>,
        digest_trailer: Option<u16>,
    ) -> Self {
        Self {
            engine,
            mask: Mgf1::new(digest.clone()),
            digest,
            rng,
            salt_length,
            salt: None,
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

impl<E, D, R> Iso9796d2PssSigner<E, D, R> {
    /// The fixed salt Bouncy Castle takes through `ParametersWithSalt`: signing uses it rather
    /// than drawing one, and the salt length follows it. Verification recomputes H with it, as
    /// Bouncy Castle does, so a signature with another salt does not verify. Needs a new
    /// `init`. Constant time.
    pub fn with_salt(mut self, salt: Vec<u8>) -> Self {
        self.salt_length = salt.len();
        self.salt = Some(salt);
        self.state = None;
        self
    }
}

impl<E: AsymmetricBlockCipher, D: Digest, R> Iso9796d2PssSigner<E, D, R> {
    /// Ends a message, dropping the message and its hash. Constant time.
    fn end_message(&mut self) {
        self.digest.reset();
        self.message_length = 0;
        self.buffer.zeroize();
    }

    /// The state, initialized for verification. Constant time.
    fn verifying(&self) -> Result<State, Iso9796d2Error<E::Error>> {
        let state = self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        if state.signing {
            return Err(Iso9796d2Error::NotForVerifying);
        }
        Ok(state)
    }

    /// The body of Bouncy Castle's `UpdateWithRecoveredMessage`: opens the block, removes the
    /// mask and finds M1 after the 0x01. Fails with the engine's error for a signature it turns
    /// down, and with `MalformedSignature` for a malformed block. Unlike Bouncy Castle, it does
    /// not write M1 over the message given. Variable time: only for public values, as the
    /// signature is.
    fn recover(&mut self, state: State, signature: &[u8]) -> Result<(), Iso9796d2Error<E::Error>> {
        let mut raw = Zeroizing::new(vec![0u8; self.engine.output_block_size()]);
        let written = self
            .engine
            .process_block(signature, &mut raw)
            .map_err(Iso9796d2Error::Cipher)?;
        let length = state.block_length;
        if written > length && raw[..written - length].iter().any(|&byte| byte != 0) {
            return Err(Iso9796d2Error::MalformedSignature);
        }
        let mut block = Zeroizing::new(vec![0u8; length]);
        let kept = written.min(length);
        block[length - kept..].copy_from_slice(&raw[written - kept..written]);

        let trailer_length = trailer_length(&block, self.digest_trailer)?;
        let digest_size = self.digest.digest_size();
        let mask_length = length
            .checked_sub(digest_size + trailer_length)
            .ok_or(Iso9796d2Error::MalformedSignature)?;
        let mut mask = vec![0u8; mask_length];
        self.mask
            .generate(&block[mask_length..mask_length + digest_size], &mut mask);
        for (byte, mask) in block.iter_mut().zip(&mask) {
            *byte ^= mask;
        }
        block[0] &= 0x7F;
        let start = block
            .iter()
            .position(|&byte| byte == 0x01)
            .map_or(length, |index| index + 1);
        let recovered_length = mask_length
            .checked_sub(start + self.salt_length)
            .filter(|_| start < length)
            .ok_or(Iso9796d2Error::MalformedSignature)?;
        self.full_message = start > 1;
        self.recovered = Some(block[start..start + recovered_length].to_vec());
        self.pre = Some(Pre {
            signature: signature.to_vec(),
            block,
            start,
            trailer_length,
        });
        Ok(())
    }
}

impl<E, D, R, P> SignerInit<P> for Iso9796d2PssSigner<E, D, R>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    P: RsaKeyParams<PaddedBigUint> + ?Sized,
{
    type Error = Iso9796d2Error<<E as AsymmetricBlockCipherInit<P>>::Error>;

    /// Bouncy Castle's `Init`: a private key signs and a public key verifies, dropping any
    /// message before. Fails with `NoTrailer` for a digest without a code, and with
    /// `KeyTooSmall` for a modulus too short for the hash, the salt and the trailer. A failure
    /// leaves the signer uninitialized. Variable time, branching on the public modulus alone;
    /// the engine's `init` aside.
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
        let block_length = (params.modulus().bits() as usize).div_ceil(8);
        let trailer_length = if trailer == TRAILER_IMPLICIT { 1 } else { 2 };
        let buffer_length = self
            .digest
            .digest_size()
            .checked_add(self.salt_length)
            .and_then(|fixed| fixed.checked_add(1 + trailer_length))
            .and_then(|fixed| block_length.checked_sub(fixed))
            .ok_or(Iso9796d2Error::KeyTooSmall)?;
        self.buffer = Zeroizing::new(vec![0; buffer_length]);
        self.digest.reset();
        self.message_length = 0;
        self.recovered = None;
        self.full_message = false;
        self.pre = None;
        self.state = Some(State {
            signing,
            block_length,
        });
        Ok(())
    }
}

impl<E, D, R> Signer for Iso9796d2PssSigner<E, D, R>
where
    E: AsymmetricBlockCipher,
    D: Digest,
    R: CryptoRng,
{
    type Error = Iso9796d2Error<E::Error>;

    /// The length of the modulus in bytes. Panics before `init`. Constant time.
    fn max_signature_size(&self) -> usize {
        self.state.expect("the signer is initialized");
        self.engine.output_block_size()
    }

    /// Keeps as much of the front of the message as fits as M1 and hashes the rest as M2; after
    /// `update_with_recovered_message`, hashes it all. Fails before `init`. Constant time as far
    /// as the digest is: it branches and copies by lengths alone.
    fn update(&mut self, mut input: &[u8]) -> Result<(), Self::Error> {
        self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        if self.pre.is_none() {
            let stored = (self.buffer.len() - self.message_length).min(input.len());
            self.buffer[self.message_length..self.message_length + stored]
                .copy_from_slice(&input[..stored]);
            self.message_length += stored;
            input = &input[stored..];
        }
        self.digest.update(input);
        Ok(())
    }

    /// Bouncy Castle's `GenerateSignature`: draws the salt, or takes the fixed one, computes H,
    /// lays out the block masked by MGF1(H), and raises it with the private key. Fails for a
    /// public key. Constant time as far as the engine is: the encoding handles only values the
    /// signature makes public, and branches on lengths alone.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        let state = self.state.ok_or(Iso9796d2Error::NotInitialized)?;
        if !state.signing {
            return Err(Iso9796d2Error::NotForSigning);
        }
        let trailer = self.trailer.expect("init checked the trailer");
        let mut salt = vec![0u8; self.salt_length];
        match &self.salt {
            Some(fixed) => salt.copy_from_slice(fixed),
            None => self.rng.fill_bytes(&mut salt),
        }
        let digest_size = self.digest.digest_size();
        let message_length = self.message_length;
        let mut hash = vec![0u8; digest_size];
        self.digest.do_final(&mut hash);
        self.digest
            .update(&((message_length as u64) * 8).to_be_bytes());
        self.digest.update(&self.buffer[..message_length]);
        self.digest.update(&hash);
        self.digest.update(&salt);
        self.digest.do_final(&mut hash);

        let length = state.block_length;
        let trailer_length = if trailer == TRAILER_IMPLICIT { 1 } else { 2 };
        let mut block = Zeroizing::new(vec![0u8; length]);
        let offset = length - message_length - salt.len() - digest_size - trailer_length - 1;
        block[offset] = 0x01;
        block[offset + 1..offset + 1 + message_length]
            .copy_from_slice(&self.buffer[..message_length]);
        block[offset + 1 + message_length..offset + 1 + message_length + salt.len()]
            .copy_from_slice(&salt);
        let mask_length = length - digest_size - trailer_length;
        let mut mask = vec![0u8; mask_length];
        self.mask.generate(&hash, &mut mask);
        for (byte, mask) in block.iter_mut().zip(&mask) {
            *byte ^= mask;
        }
        block[mask_length..mask_length + digest_size].copy_from_slice(&hash);
        if trailer == TRAILER_IMPLICIT {
            block[length - 1] = TRAILER_IMPLICIT as u8;
        } else {
            block[length - 2..].copy_from_slice(&trailer.to_be_bytes());
        }
        block[0] &= 0x7F;
        let result = self
            .engine
            .process_block(&block, output)
            .map_err(Iso9796d2Error::Cipher);
        self.end_message();
        result
    }

    /// Bouncy Castle's `VerifySignature`: finishes Hash(M2), opens the block with the public
    /// key or takes the one `update_with_recovered_message` opened, recomputes H with the
    /// recovered M1 and the salt, fixed or found in the block, and compares it, and then the
    /// M1 given; a signature the engine turns down or a malformed block does not verify, nor
    /// does a trailer naming another digest, as in Bouncy Castle. Variable time: only for
    /// public values, as the signature and the message are; H and M1 are compared without an
    /// early exit.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        let state = self.verifying()?;
        match &self.pre {
            None => {
                if self.recover(state, signature).is_err() {
                    self.end_message();
                    return Ok(false);
                }
            }
            Some(pre) if pre.signature != signature => {
                return Err(Iso9796d2Error::DifferentSignature);
            }
            Some(_) => {}
        }
        let digest_size = self.digest.digest_size();
        let mut m2_hash = vec![0u8; digest_size];
        self.digest.do_final(&mut m2_hash);
        let Pre {
            block,
            start,
            trailer_length,
            ..
        } = self.pre.take().expect("recovered above");
        let recovered = self.recovered.take().expect("recovered with the block");
        self.digest
            .update(&((recovered.len() as u64) * 8).to_be_bytes());
        self.digest.update(&recovered);
        self.digest.update(&m2_hash);
        let salt_start = start + recovered.len();
        let salt = match &self.salt {
            Some(fixed) => fixed.as_slice(),
            None => &block[salt_start..salt_start + self.salt_length],
        };
        self.digest.update(salt);
        let mut hash = vec![0u8; digest_size];
        self.digest.do_final(&mut hash);
        let hash_start = block.len() - trailer_length - digest_size;
        if !fixed_time_eq(&hash, &block[hash_start..hash_start + digest_size]) {
            self.full_message = false;
            self.end_message();
            return Ok(false);
        }
        let same = self.message_length == 0
            || (self.message_length == recovered.len()
                && fixed_time_eq(&self.buffer[..self.message_length], &recovered));
        self.recovered = Some(recovered);
        self.end_message();
        Ok(same)
    }

    /// Drops the message, the recovered message and the signature waiting for verification,
    /// keeping the key. Constant time.
    fn reset(&mut self) {
        self.end_message();
        self.recovered = None;
        self.full_message = false;
        self.pre = None;
    }
}

impl<E, D, R> SignerWithRecovery for Iso9796d2PssSigner<E, D, R>
where
    E: AsymmetricBlockCipher,
    D: Digest,
    R: CryptoRng,
{
    /// Whether the last verification recovered the whole message. Constant time.
    fn has_full_message(&self) -> bool {
        self.full_message
    }

    /// The M1 the last verification or `update_with_recovered_message` recovered. Constant
    /// time.
    fn recovered_message(&self) -> Option<&[u8]> {
        self.recovered.as_deref()
    }

    /// Bouncy Castle's `UpdateWithRecoveredMessage`: recovers M1, so that `update` needs only
    /// M2. Fails with the engine's error for a signature it turns down, and with
    /// `MalformedSignature` for a malformed block. Variable time: only for public values, as
    /// the signature is.
    fn update_with_recovered_message(&mut self, signature: &[u8]) -> Result<(), Self::Error> {
        let state = self.verifying()?;
        self.recover(state, signature)
    }
}
