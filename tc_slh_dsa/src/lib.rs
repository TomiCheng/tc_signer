//! SLH-DSA (FIPS 205) signatures, after Bouncy Castle's `SlhDsaSigner` and `HashSlhDsaSigner`: the
//! twelve parameter sets, the keys and their generator, and the signers, which implement
//! `tc_signer`'s contracts. A pure software implementation; it hashes with `tc_sha` and
//! `tc_keccak`.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_signer::{Signer, SignerInit};
//! use tc_slh_dsa::{
//!     SlhDsaKeyGenerationParams, SlhDsaKeyPairGenerator, SlhDsaParameters, SlhDsaPublicKey,
//!     SlhDsaSigner,
//! };
//!
//! // The signer generates a key pair and publishes the public key's encoding.
//! let params = SlhDsaParameters::SHAKE_128F;
//! let mut rng = rand::rng();
//! let mut generator = SlhDsaKeyPairGenerator::new(&mut rng);
//! generator.init(&SlhDsaKeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//! let published = public_key.encoding().to_vec();
//!
//! // It signs the message with the private key and sends both. The buffer takes the maximum
//! // size; the returned length is the signature's.
//! let mut signer = SlhDsaSigner::new(params, &mut rng);
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//! signature.truncate(length);
//!
//! // The verifier rebuilds the public key from the bytes it received, which `init` checks;
//! // verifying draws no randomness.
//! let public_key = SlhDsaPublicKey::from_encoding(params, published);
//! let mut verifier = SlhDsaSigner::deterministic(params);
//! verifier.init(&public_key)?;
//! verifier.update(b"attack at dawn")?;
//! assert!(verifier.verify_signature(&signature)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod adrs;
mod engine;
mod error;
mod hash;
mod key_pair_generator;
mod params;
mod signer;
mod tree;

pub use error::SlhDsaError;
pub use key_pair_generator::SlhDsaKeyPairGenerator;
pub use params::{SlhDsaKeyGenerationParams, SlhDsaParameters, SlhDsaPrivateKey, SlhDsaPublicKey};
pub use signer::{Deterministic, HashSlhDsaSigner, SlhDsaSigner};
