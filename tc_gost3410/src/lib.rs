//! GOST R 34.10-94 after Bouncy Castle: `Gost3410Parameters` and their validation data, the
//! keys, the key pair generator, the group generator of procedures A, A', B, B' and C, the
//! CryptoPro parameter sets in [`named_domains`], and `Gost3410Signer`, which implements `Dsa`
//! of `tc_dsa`. To sign a whole message, put it under `tc_dsa`'s `Gost3410DigestSigner` with a
//! GOST R 34.11 digest.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_dsa::Gost3410DigestSigner;
//! use tc_gost3410::{
//!     Gost3410GroupGenerator, Gost3410KeyGenerationParams, Gost3410KeyPairGenerator,
//!     Gost3410Signer,
//! };
//! use tc_gost3411::Gost3411Digest;
//! use tc_signer::{Signer, SignerInit};
//!
//! // The group: a 512-bit p and a 256-bit q by procedure A; real use takes the 1024 bits of
//! // procedure B, or a set of `named_domains`.
//! let mut group_generator = Gost3410GroupGenerator::new(rand::rng());
//! group_generator.init(512, 1)?;
//! let params = group_generator.generate_group()?;
//!
//! // The signer's key pair: x stays here and is wiped on drop, y goes to the verifier.
//! let mut generator = Gost3410KeyPairGenerator::new(rand::rng());
//! generator.init(&Gost3410KeyGenerationParams::new(params))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // Sign the GOST R 34.11-94 hash of the whole message; the signature is s ‖ r.
//! let mut signer = Gost3410DigestSigner::new(Gost3410Signer::new(rand::rng()), Gost3411Digest::new());
//! signer.init(&private_key)?;
//! signer.update(b"hello")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//!
//! // Verify: check a public key received from someone else, then verify with the same digest.
//! public_key.validate()?;
//! let mut verifier =
//!     Gost3410DigestSigner::new(Gost3410Signer::new(rand::rng()), Gost3411Digest::new());
//! verifier.init(&public_key)?;
//! verifier.update(b"hello")?;
//! assert!(verifier.verify_signature(&signature[..length])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod error;
mod gost3410_error;
mod group_generator;
mod key_pair_generator;
mod math;
pub mod named_domains;
mod params;
mod signer;

pub use error::Gost3410SignerError;
pub use gost3410_error::Gost3410Error;
pub use group_generator::Gost3410GroupGenerator;
pub use key_pair_generator::Gost3410KeyPairGenerator;
pub use params::{
    Gost3410KeyGenerationParams, Gost3410Parameters, Gost3410PrivateKey, Gost3410PublicKey,
    Gost3410ValidationParameters,
};
pub use signer::Gost3410Signer;
