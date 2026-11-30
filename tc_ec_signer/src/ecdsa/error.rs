use core::fmt;

/// What Bouncy Castle's `ECDsaSigner` turns down when signing or verifying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcdsaError {
    /// A signature was asked for before `init`.
    NotInitialized,
    /// The key's curve has no order, or an even one.
    MissingOrder,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify.
    NotForVerifying,
}

impl fmt::Display for EcdsaError {
    /// Writes the message. Constant time; the formatter decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the signer is not initialized",
            Self::MissingOrder => "the curve has no odd order",
            Self::NotForSigning => "signing requires a private key",
            Self::NotForVerifying => "verification requires a public key",
        })
    }
}

impl core::error::Error for EcdsaError {}
