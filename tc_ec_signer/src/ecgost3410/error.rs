use core::fmt;

/// What Bouncy Castle's `ECGost3410Signer` turns down when signing or verifying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcGost3410Error {
    /// Signing or verifying was asked for before `init`.
    NotInitialized,
    /// The curve of the key has no order, or an even one.
    MissingOrder,
    /// Signing was asked for after `init` with a public key.
    NotForSigning,
    /// Verifying was asked for after `init` with a private key.
    NotForVerifying,
}

impl fmt::Display for EcGost3410Error {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the signer is not initialized",
            Self::MissingOrder => "the curve has no odd order",
            Self::NotForSigning => "not initialized for signing",
            Self::NotForVerifying => "not initialized for verification",
        })
    }
}

impl core::error::Error for EcGost3410Error {}
