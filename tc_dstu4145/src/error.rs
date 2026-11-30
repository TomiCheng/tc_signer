use core::fmt;

/// What `Dstu4145Signer` turns down when signing or verifying.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Dstu4145Error {
    /// Signing or verifying was asked for before `init`.
    NotInitialized,
    /// Signing was asked for after `init` with a public key.
    NotForSigning,
    /// Verifying was asked for after `init` with a private key.
    NotForVerifying,
    /// The curve has no order n.
    MissingOrder,
}

impl fmt::Display for Dstu4145Error {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the formatter
    /// decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the signer is not initialized",
            Self::NotForSigning => "EC private key required for signing",
            Self::NotForVerifying => "EC public key required for verification",
            Self::MissingOrder => "the curve has no order",
        })
    }
}

impl core::error::Error for Dstu4145Error {}
