//! RSA signatures after Bouncy Castle, implementing the contracts of `tc_signer`:
//!
//! - [`RsaDigestSigner`] — PKCS#1 v1.5 (RSASSA-PKCS1-v1_5) over a `DigestInfo`.
//! - [`PssSigner`] — RSASSA-PSS, with MGF1 or an XOF as the mask.
//! - [`X931Signer`] — ANSI X9.31.
//! - [`Iso9796d2Signer`], [`Iso9796d2PssSigner`] — ISO/IEC 9796-2 schemes 1, 2 and 3, which
//!   recover the message from the signature.
//! - [`GenericSigner`] — the hash through any asymmetric block cipher, as in NONEwithRSA.
//!
//! Each signer takes its RSA engine and digest as type parameters, and is initialized with a
//! private key to sign or a public key to verify. A signature that does not verify is
//! `Ok(false)`. Each method's documentation states whether it is constant or variable time.
//!
//! Alice signs a message with her private key, and anyone with her public key can check it:
//!
//! ```
//! use tc_asn1_x509::alg::AlgorithmIdentifier;
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
//! use tc_rsa_signer::RsaDigestSigner;
//! use tc_sha::Sha256Digest;
//! use tc_signer::{Signer, SignerInit};
//!
//! // Alice makes a 2048-bit key pair.
//! let mut generator = RsaKeyGenerator::new(rand::rng());
//! generator.init(&RsaKeyGenerationParams::new())?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // The signer hashes with SHA-256, and names it by id-sha256 in the DigestInfo it signs.
//! let sha256 = AlgorithmIdentifier::with_null("2.16.840.1.101.3.4.2.1".parse()?);
//! let mut signer = RsaDigestSigner::new(RsaEngine::new(), Sha256Digest::new(), sha256);
//!
//! // She signs with her private key...
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = [0; 256];
//! let len = signer.generate_signature(&mut signature)?;
//!
//! // ...and Bob checks it with her public key.
//! signer.init(&public_key)?;
//! signer.update(b"attack at dawn")?;
//! assert!(signer.verify_signature(&signature[..len])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! An ISO/IEC 9796-2 signature carries the message itself, as much of it as fits, so a short
//! message needs to travel only as its signature:
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_rsa::{RsaEngine, RsaKeyGenerationParams, RsaKeyGenerator};
//! use tc_rsa_signer::Iso9796d2Signer;
//! use tc_sha::Sha256Digest;
//! use tc_signer::{Signer, SignerInit, SignerWithRecovery};
//!
//! let mut generator = RsaKeyGenerator::new(rand::rng());
//! generator.init(&RsaKeyGenerationParams::new())?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//! let mut signer = Iso9796d2Signer::new(RsaEngine::new(), Sha256Digest::new());
//!
//! // Alice signs, and sends Bob the signature alone.
//! signer.init(&private_key)?;
//! signer.update(b"pay Bob 10 coins")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let len = signer.generate_signature(&mut signature)?;
//! signature.truncate(len);
//!
//! // Bob checks the signature, and reads the message out of it.
//! signer.init(&public_key)?;
//! assert!(signer.verify_signature(&signature)?);
//! assert!(signer.has_full_message());
//! assert_eq!(signer.recovered_message(), Some(&b"pay Bob 10 coins"[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod error;
mod generic_error;
mod generic_signer;
mod iso9796d2_error;
mod iso9796d2_pss_signer;
mod iso9796d2_signer;
pub mod iso_trailers;
mod mask_generator;
mod pss_error;
mod pss_signer;
mod rsa_digest_signer;
mod x931_error;
mod x931_signer;

pub use error::RsaDigestSignerError;
pub use generic_error::GenericSignerError;
pub use generic_signer::GenericSigner;
pub use iso9796d2_error::Iso9796d2Error;
pub use iso9796d2_pss_signer::Iso9796d2PssSigner;
pub use iso9796d2_signer::Iso9796d2Signer;
pub use mask_generator::{MaskGenerator, Mgf1, XofMgf};
pub use pss_error::PssSignerError;
pub use pss_signer::PssSigner;
pub use rsa_digest_signer::RsaDigestSigner;
pub use x931_error::X931SignerError;
pub use x931_signer::X931Signer;
