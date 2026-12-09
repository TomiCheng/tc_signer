use crate::iso_trailers::TRAILER_IMPLICIT;
use crate::{MaskGenerator, Mgf1, PssSignerError};
use core::fmt::Display;
use rand_core::CryptoRng;
use std::vec;
use std::vec::Vec;
use tc_asym_cipher::{AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection};
use tc_bigint::PaddedBigUint;
use tc_constant_time::fixed_time_eq;
use tc_digest::util::Prehash;
use tc_digest::{Digest, TryDigest};
use tc_rsa::RsaKeyParams;
use tc_signer::{Signer, SignerInit};
use tc_zeroize::Zeroizing;

/// Bouncy Castle's `PssSigner`: RSASSA-PSS of RFC 8017 8.1. The message is hashed with `C`
/// (usually the same as `D`; with [`raw`](PssSigner::raw), the caller's own hash), M' =
/// 0x00 × 8 ‖ mHash ‖ salt is hashed with `D`, the mask comes from `M` and the salt from `R`,
/// and the RSA engine `E` raises the result.
///
/// By default the salt is as long as the hash, MGF1 uses the same digest, and the trailer
/// byte is 0xBC. A signature the engine turns down does not verify, where Bouncy Castle
/// throws.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
/// use tc_rsa_signer::PssSigner;
/// use tc_sha::Sha256Digest;
/// use tc_signer::{Signer, SignerInit};
///
/// let mut generator = RsaKeyGenerator::new(rand::rng());
/// generator.init(&RsaKeyGenerationParams::new())?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // Sign with the private key. Each signature draws a new salt, so it differs every time.
/// let mut signer = PssSigner::new(RsaEngine::new(), Sha256Digest::default(), rand::rng());
/// signer.init(&private_key)?;
/// signer.update(b"hello")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// // Verify with the public key.
/// let mut verifier = PssSigner::new(RsaEngine::new(), Sha256Digest::default(), rand::rng());
/// verifier.init(&public_key)?;
/// verifier.update(b"hello")?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct PssSigner<E, D, M, R, C = D> {
    engine: E,
    content: C,
    digest: D,
    mask: M,
    rng: R,
    salt_length: usize,
    salt: Option<Vec<u8>>,
    trailer: u8,
    state: Option<State>,
}

/// The direction `init` set, and the length of EM in bits and in bytes.
#[derive(Clone, Copy)]
struct State {
    signing: bool,
    em_bits: usize,
    em_len: usize,
}

impl<E, D: Digest + Clone, R> PssSigner<E, D, Mgf1<D>, R> {
    /// Bouncy Castle's `PssSigner(cipher, digest)`: the salt is as long as the hash, and MGF1
    /// uses the same digest. Constant time.
    pub fn new(engine: E, digest: D, rng: R) -> Self {
        Self {
            engine,
            content: digest.clone(),
            mask: Mgf1::new(digest.clone()),
            salt_length: digest.digest_size(),
            digest,
            rng,
            salt: None,
            trailer: TRAILER_IMPLICIT as u8,
            state: None,
        }
    }
}

impl<E, D: Digest + Clone + Display, R> PssSigner<E, D, Mgf1<D>, R, Prehash> {
    /// Bouncy Castle's `CreateRawSigner(cipher, digest)`: `update` takes the caller's hash by
    /// `digest`, not the message, and `generate_signature` and `verify_signature` fail with
    /// `Digest` for a hash of the wrong length. Otherwise as [`new`](PssSigner::new). Constant
    /// time.
    pub fn raw(engine: E, digest: D, rng: R) -> Self {
        Self {
            engine,
            content: Prehash::for_digest(&digest),
            mask: Mgf1::new(digest.clone()),
            salt_length: digest.digest_size(),
            digest,
            rng,
            salt: None,
            trailer: TRAILER_IMPLICIT as u8,
            state: None,
        }
    }
}

impl<E, D, M, R, C> PssSigner<E, D, M, R, C> {
    /// Replaces the mask generation function, with an [`Mgf1`] over another digest or an
    /// [`XofMgf`](crate::XofMgf). Constant time.
    pub fn with_mask<N>(self, mask: N) -> PssSigner<E, D, N, R, C> {
        PssSigner {
            engine: self.engine,
            content: self.content,
            digest: self.digest,
            mask,
            rng: self.rng,
            salt_length: self.salt_length,
            salt: self.salt,
            trailer: self.trailer,
            state: None,
        }
    }

    /// Draws a random salt of `salt_length` bytes instead. Needs a new `init`, which fails
    /// with `KeyTooSmall` if the key cannot hold it. Constant time.
    pub fn with_salt_length(mut self, salt_length: usize) -> Self {
        self.salt_length = salt_length;
        self.salt = None;
        self.state = None;
        self
    }

    /// Uses a fixed salt, which verification also requires of the signature. Needs a new
    /// `init`. Constant time.
    pub fn with_salt(mut self, salt: Vec<u8>) -> Self {
        self.salt_length = salt.len();
        self.salt = Some(salt);
        self.state = None;
        self
    }

    /// Uses `trailer` as the trailer byte. Constant time.
    pub fn with_trailer(mut self, trailer: u8) -> Self {
        self.trailer = trailer;
        self
    }
}

impl<E, D, M, R, C, P> SignerInit<P> for PssSigner<E, D, M, R, C>
where
    E: AsymmetricBlockCipher + AsymmetricBlockCipherInit<P>,
    D: Digest,
    C: TryDigest,
    P: RsaKeyParams<PaddedBigUint> + ?Sized,
{
    type Error = PssSignerError<<E as AsymmetricBlockCipherInit<P>>::Error, C::Error>;

    /// Bouncy Castle's `Init`: a private key signs and a public key verifies, starting a new
    /// message. emBits, the bits of the modulus less one, must hold 8·hLen + 8·sLen + 9 bits,
    /// or `init` fails with `KeyTooSmall`. A failure leaves the signer uninitialized. Variable
    /// time, branching on the public length of the modulus alone; the engine's `init` aside.
    fn init(&mut self, params: &P) -> Result<(), Self::Error> {
        self.state = None;
        self.content.try_reset().map_err(PssSignerError::Digest)?;
        let signing = params.is_private_key();
        let direction = if signing {
            CipherDirection::Encrypt
        } else {
            CipherDirection::Decrypt
        };
        self.engine
            .init(direction, params)
            .map_err(PssSignerError::Cipher)?;
        let em_bits = (params.modulus().bits() as usize).saturating_sub(1);
        let needed = self
            .digest
            .digest_size()
            .checked_add(self.salt_length)
            .and_then(|bytes| bytes.checked_mul(8))
            .and_then(|bits| bits.checked_add(9));
        if needed.is_none_or(|needed| em_bits < needed) {
            return Err(PssSignerError::KeyTooSmall);
        }
        self.state = Some(State {
            signing,
            em_bits,
            em_len: em_bits.div_ceil(8),
        });
        Ok(())
    }
}

impl<E, D, M, R, C> Signer for PssSigner<E, D, M, R, C>
where
    E: AsymmetricBlockCipher,
    D: Digest,
    M: MaskGenerator,
    R: CryptoRng,
    C: TryDigest,
{
    type Error = PssSignerError<E::Error, C::Error>;

    /// The length of the modulus in bytes. Panics before `init`. Constant time.
    fn max_signature_size(&self) -> usize {
        self.state.expect("the signer is initialized");
        self.engine.output_block_size()
    }

    /// Hashes `input` into the message. Fails before `init`. Constant time as far as the
    /// digest is.
    fn update(&mut self, input: &[u8]) -> Result<(), Self::Error> {
        self.state.ok_or(PssSignerError::NotInitialized)?;
        self.content
            .try_update(input)
            .map_err(PssSignerError::Digest)
    }

    /// Bouncy Castle's `GenerateSignature`: EM = maskedDB ‖ H ‖ trailer, with DB = PS ‖ 0x01 ‖
    /// salt, raised by the engine with the private key, into a signature as long as the
    /// modulus. Fails for a public key. Constant time as far as the engine is: the encoding
    /// handles only the public hash and salt, and branches on lengths alone.
    fn generate_signature(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        let state = self.state.ok_or(PssSignerError::NotInitialized)?;
        if !state.signing {
            return Err(PssSignerError::NotForSigning);
        }
        let h_len = self.digest.digest_size();
        let s_len = self.salt_length;
        let mut m_dash = vec![0u8; 8 + h_len + s_len];
        self.content
            .try_do_final(&mut m_dash[8..8 + h_len])
            .map_err(PssSignerError::Digest)?;
        match &self.salt {
            Some(salt) => m_dash[8 + h_len..].copy_from_slice(salt),
            None => self.rng.fill_bytes(&mut m_dash[8 + h_len..]),
        }
        let mut h = vec![0u8; h_len];
        self.digest.update(&m_dash);
        self.digest.do_final(&mut h);

        let em_len = state.em_len;
        let db_len = em_len - h_len - 1;
        let mut block = Zeroizing::new(vec![0u8; em_len]);
        block[db_len - s_len - 1] = 0x01;
        block[db_len - s_len..db_len].copy_from_slice(&m_dash[8 + h_len..]);
        let mut mask = vec![0u8; db_len];
        self.mask.generate(&h, &mut mask);
        for (byte, mask) in block.iter_mut().zip(&mask) {
            *byte ^= mask;
        }
        block[db_len..em_len - 1].copy_from_slice(&h);
        block[0] &= 0xFF >> (8 * em_len - state.em_bits);
        block[em_len - 1] = self.trailer;
        self.engine
            .process_block(&block, output)
            .map_err(PssSignerError::Cipher)
    }

    /// Bouncy Castle's `VerifySignature`: recovers EM with the public key, checks the trailer
    /// byte, the spare top bits, PS and 0x01, and compares H with the hash recomputed with the
    /// salt; a signature the engine turns down does not verify. Fails for a private key.
    /// Variable time: only for public values, as the signature and the message are; H is
    /// compared without an early exit.
    fn verify_signature(&mut self, signature: &[u8]) -> Result<bool, Self::Error> {
        let state = self.state.ok_or(PssSignerError::NotInitialized)?;
        if state.signing {
            return Err(PssSignerError::NotForVerifying);
        }
        let h_len = self.digest.digest_size();
        let s_len = self.salt_length;
        let mut m_dash = vec![0u8; 8 + h_len + s_len];
        self.content
            .try_do_final(&mut m_dash[8..8 + h_len])
            .map_err(PssSignerError::Digest)?;

        let mut decrypted = vec![0u8; self.engine.output_block_size()];
        let Ok(length) = self.engine.process_block(signature, &mut decrypted) else {
            return Ok(false);
        };
        let decrypted = &decrypted[..length];
        // EM is emLen bytes; any leading bytes of the engine's output beyond it must be zero.
        let em_len = state.em_len;
        let mut block = vec![0u8; em_len];
        if length > em_len {
            let (extra, em) = decrypted.split_at(length - em_len);
            if extra.iter().any(|&byte| byte != 0) {
                return Ok(false);
            }
            block.copy_from_slice(em);
        } else {
            block[em_len - length..].copy_from_slice(decrypted);
        }

        let first_mask = 0xFFu8 >> (8 * em_len - state.em_bits);
        if block[0] & !first_mask != 0 || block[em_len - 1] != self.trailer {
            return Ok(false);
        }
        let db_len = em_len - h_len - 1;
        let mut mask = vec![0u8; db_len];
        self.mask.generate(&block[db_len..em_len - 1], &mut mask);
        for (byte, mask) in block.iter_mut().zip(&mask) {
            *byte ^= mask;
        }
        block[0] &= first_mask;
        let separator = db_len - s_len - 1;
        if block[..separator].iter().any(|&byte| byte != 0) || block[separator] != 0x01 {
            return Ok(false);
        }
        let salt = &block[db_len - s_len..db_len];
        if self
            .salt
            .as_ref()
            .is_some_and(|fixed| !fixed_time_eq(fixed, salt))
        {
            return Ok(false);
        }
        m_dash[8 + h_len..].copy_from_slice(salt);
        let mut h = vec![0u8; h_len];
        self.digest.update(&m_dash);
        self.digest.do_final(&mut h);
        Ok(fixed_time_eq(&h, &block[db_len..em_len - 1]))
    }

    /// Drops the message, keeping the key. Constant time.
    fn reset(&mut self) {
        let _ = self.content.try_reset();
    }
}
