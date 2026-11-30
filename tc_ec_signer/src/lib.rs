//! The elliptic-curve signatures of Bouncy Castle that sign a hash with `tc_dsa`'s `Dsa`:
//! [`EcdsaSigner`] (ECDSA), [`EcGost3410Signer`] (GOST R 34.10-2001 and -2012) and
//! [`EcnrSigner`] (ECNR, IEEE P1363). Keys come from `tc_ec_key`, and `tc_dsa`'s digest
//! signers sign whole messages.
//!
//! Alice signs a message with her private key, and anyone with her public key can check it:
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_digest::Digest;
//! use tc_dsa::{Dsa, DsaInit, HMacDsaKCalculator};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_ec_signer::EcdsaSigner;
//! use tc_fp_curve::FpCtCurve;
//! use tc_fp_curve::named_curves::SECP256R1;
//! use tc_sha::Sha256Digest;
//!
//! // Alice makes a key pair on a constant-time curve.
//! let field = SECP256R1.field();
//! let curve = SECP256R1.ct_curve(&field);
//! let g = SECP256R1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&FpCtCurve<'_>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // ECDSA signs the hash of the message, which comes first.
//! let mut digest = Sha256Digest::new();
//! digest.update(b"attack at dawn");
//! let mut hash = [0; 32];
//! digest.do_final(&mut hash);
//!
//! // She signs with her private key, k drawn as RFC 6979 does...
//! let mut signer = EcdsaSigner::new(HMacDsaKCalculator::new(Sha256Digest::new()));
//! signer.init(&private_key)?;
//! let (r, s) = signer.generate_signature(&hash)?;
//!
//! // ...and Bob checks (r, s) with her public key.
//! signer.init(&public_key)?;
//! assert!(signer.verify_signature(&hash, &r, &s)?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! To sign the message itself and encode the signature, wrap the signer in `tc_dsa`'s
//! `DsaDigestSigner`, which hashes the message and writes (r, s) as DER:
//!
//! ```
//! use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
//! use tc_dsa::{DsaDigestSigner, HMacDsaKCalculator};
//! use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
//! use tc_ec_signer::EcdsaSigner;
//! use tc_fp_curve::FpCtCurve;
//! use tc_fp_curve::named_curves::SECP256R1;
//! use tc_sha::Sha256Digest;
//! use tc_signer::{Signer, SignerInit};
//!
//! let field = SECP256R1.field();
//! let curve = SECP256R1.ct_curve(&field);
//! let g = SECP256R1.ct_generator(&curve);
//! let mut rng = rand::rng();
//! let mut generator = EcKeyPairGenerator::<&FpCtCurve<'_>, _>::new(&mut rng);
//! generator.init(&EcKeyGenerationParams::new(g))?;
//! let (public_key, private_key) = generator.generate_key_pair()?;
//!
//! // ECDSA with the deterministic k of RFC 6979, the signature in DER.
//! let ecdsa = || EcdsaSigner::new(HMacDsaKCalculator::new(Sha256Digest::new()));
//! let mut signer = DsaDigestSigner::new(ecdsa(), Sha256Digest::new());
//! signer.init(&private_key)?;
//! signer.update(b"hello")?;
//! let mut signature = vec![0; signer.max_signature_size()];
//! let length = signer.generate_signature(&mut signature)?;
//!
//! let mut verifier = DsaDigestSigner::new(ecdsa(), Sha256Digest::new());
//! verifier.init(&public_key)?;
//! verifier.update(b"hello")?;
//! assert!(verifier.verify_signature(&signature[..length])?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod ecdsa;
mod ecgost3410;
mod ecnr;

pub use ecdsa::{EcdsaError, EcdsaSigner};
pub use ecgost3410::{EcGost3410Error, EcGost3410Signer};
pub use ecnr::{EcnrError, EcnrSigner};
