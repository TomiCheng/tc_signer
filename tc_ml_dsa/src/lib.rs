//! ML-DSA (FIPS 204) signatures, after Bouncy Castle's `MLDsaSigner` and `HashMLDsaSigner`: the
//! three parameter sets, the keys and their generator, and the signers, which implement
//! `tc_signer`'s contracts. A pure software implementation; it hashes with `tc_keccak`'s SHAKE.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_ml_dsa::{
//!     MlDsaKeyGenerationParams, MlDsaKeyPairGenerator, MlDsaParameters, MlDsaPublicKey,
//!     MlDsaSigner,
//! };
//! use tc_signer::{Signer, SignerInit};
//!
//! // The signer generates a key pair and publishes the public key's encoding.
//! let params = MlDsaParameters::ML_DSA_65;
//! let mut rng = rand::rng();
//! let mut generator = MlDsaKeyPairGenerator::new(&mut rng);
//! generator.init(&MlDsaKeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//! let published = public_key.encoding().to_vec();
//!
//! // It signs the message with the private key and sends both. The buffer takes the maximum
//! // size; the returned length is the signature's.
//! let mut signer = MlDsaSigner::new(params, &mut rng);
//! signer.init(&private_key)?;
//! signer.update(b"attack at dawn")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//! signature.truncate(length);
//!
//! // The verifier rebuilds the public key from the bytes it received, which `init` checks;
//! // verifying draws no randomness.
//! let public_key = MlDsaPublicKey::from_encoding(params, published);
//! let mut verifier = MlDsaSigner::deterministic(params);
//! verifier.init(&public_key)?;
//! verifier.update(b"attack at dawn")?;
//! assert!(verifier.verify_signature(&signature)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod engine;
mod error;
mod key_pair_generator;
mod ntt;
mod params;
mod poly;
mod reduce;
mod rounding;
mod signer;

pub use error::MlDsaError;
pub use key_pair_generator::MlDsaKeyPairGenerator;
pub use params::{MlDsaKeyGenerationParams, MlDsaParameters, MlDsaPrivateKey, MlDsaPublicKey};
pub use signer::{Deterministic, HashMlDsaSigner, MlDsaSigner};
