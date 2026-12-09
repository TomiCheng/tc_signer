use core::fmt;

use std::io;
use tc_asym_encoding::EncodingError;

/// What can go wrong in an RSA signer. `E` is the error of the RSA engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RsaDigestSignerError<E> {
    /// The signer was used before `init`.
    NotInitialized,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify.
    NotForVerifying,
    /// The `DigestInfo` could not be DER encoded, or, for a signer without one of its own, the
    /// input does not decode as a `DigestInfo`.
    Encoding(io::ErrorKind),
    /// The PKCS#1 encoding or the engine failed, such as a key too short for the `DigestInfo`.
    Cipher(EncodingError<E>),
}

impl<E: fmt::Display> fmt::Display for RsaDigestSignerError<E> {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter's own time aside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::Encoding(error) => write!(f, "unable to encode the DigestInfo: {error}"),
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error> core::error::Error for RsaDigestSignerError<E> {}
