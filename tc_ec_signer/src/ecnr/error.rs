use core::fmt;

/// What Bouncy Castle's `ECNRSigner` turns down when signing or verifying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcnrError {
    /// Signing or verifying was asked for before `init`.
    NotInitialized,
    /// The curve of the key has no order, or an even one.
    MissingOrder,
    /// Signing was asked for after `init` with a public key.
    NotForSigning,
    /// Verifying was asked for after `init` with a private key.
    NotForVerifying,
    /// The message has more bits than the order of the group.
    InputTooLarge,
}

impl fmt::Display for EcnrError {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the signer is not initialized",
            Self::MissingOrder => "the curve has no odd order",
            Self::NotForSigning => "not initialised for signing",
            Self::NotForVerifying => "not initialised for verifying",
            Self::InputTooLarge => "input too large for ECNR key.",
        })
    }
}

impl core::error::Error for EcnrError {}
