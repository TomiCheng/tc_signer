//! The DSTU 4145-2002 signature over elliptic curves on GF(2^m), after Bouncy Castle's
//! `Dstu4145Signer` and `Dstu4145KeyPairGenerator`. `Dstu4145Signer` implements `Dsa` of
//! `tc_dsa` over the keys of `tc_ec_key`, and `tc_dsa`'s `DsaDigestSigner` signs whole
//! messages with it.
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_dsa::{DsaDigestSigner, PlainDsaEncoding, RandomDsaKCalculator};
//! use tc_dstu4145::{Dstu4145KeyPairGenerator, Dstu4145Signer};
//! use tc_ec_key::EcKeyGenerationParams;
//! use tc_f2m_curve::F2mCtCurve;
//! use tc_f2m_curve::named_curves::SECT163R2;
//! use tc_sha::Sha256Digest;
//! use tc_signer::{Signer, SignerInit};
//!
//! // A key pair, whose public key is −d·G. Real use takes a DSTU 4145 curve; this borrows one
//! // of SEC 2.
//! let curve = SECT163R2.ct_curve();
//! let g = SECT163R2.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = Dstu4145KeyPairGenerator::<&F2mCtCurve, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // Sign with a random e, as r ‖ s without DER.
//! let dstu = || Dstu4145Signer::new(RandomDsaKCalculator::new(rand::rng()));
//! let mut signer = DsaDigestSigner::with_encoding(dstu(), Sha256Digest::new(), PlainDsaEncoding);
//! signer.init(&private_key)?;
//! signer.update(b"hello")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//!
//! let mut verifier = DsaDigestSigner::with_encoding(dstu(), Sha256Digest::new(), PlainDsaEncoding);
//! verifier.init(&public_key)?;
//! verifier.update(b"hello")?;
//! assert!(verifier.verify_signature(&signature[..length])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod curve;
mod error;
mod key_pair_generator;
mod signer;

pub use curve::Dstu4145Curve;
pub use error::Dstu4145Error;
pub use key_pair_generator::Dstu4145KeyPairGenerator;
pub use signer::Dstu4145Signer;
