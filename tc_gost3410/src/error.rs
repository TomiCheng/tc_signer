use crate::Gost3410Error;
use core::fmt;

/// What `Gost3410Signer` turns down when signing or verifying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gost3410SignerError {
    /// Signing or verifying was asked for before `init`.
    NotInitialized,
    /// Signing was asked for after `init` with a public key.
    NotForSigning,
    /// Verifying was asked for after `init` with a private key.
    NotForVerifying,
    /// The key or its parameters fail validation.
    InvalidKey(Gost3410Error),
}

impl fmt::Display for Gost3410SignerError {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the formatter
    /// decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("GOST3410 private key required for signing"),
            Self::NotForVerifying => f.write_str("GOST3410 public key required for verification"),
            Self::InvalidKey(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for Gost3410SignerError {}
