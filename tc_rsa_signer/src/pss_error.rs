use core::convert::Infallible;
use core::fmt;

/// What can go wrong in a `PssSigner`. `E` is the error of the RSA engine, and `C` that of the
/// message digest, such as a prehash of the wrong length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PssSignerError<E, C = Infallible> {
    /// The signer was used before `init`.
    NotInitialized,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify.
    NotForVerifying,
    /// The key is too short for the hash and the salt.
    KeyTooSmall,
    /// The message digest failed.
    Digest(C),
    /// The RSA engine failed.
    Cipher(E),
}

impl<E: fmt::Display, C: fmt::Display> fmt::Display for PssSignerError<E, C> {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter's own time aside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::KeyTooSmall => f.write_str("key too small for specified hash and salt lengths"),
            Self::Digest(error) => error.fmt(f),
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error, C: core::error::Error> core::error::Error for PssSignerError<E, C> {}
