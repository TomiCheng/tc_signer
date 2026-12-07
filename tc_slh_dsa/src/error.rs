use core::fmt;

/// What SLH-DSA turns down: a key, a parameter set or an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SlhDsaError {
    /// Signing or verifying before `init`.
    NotInitialized,
    /// Signing with a public key.
    NotForSigning,
    /// Verifying with a private key.
    NotForVerification,
    /// The key's parameter set differs from the signer's.
    ParameterMismatch,
    /// A key encoding or a seed has the wrong length.
    InvalidKeyLength,
    /// The context is longer than 255 bytes.
    ContextTooLong,
    /// The signature buffer is too short.
    OutputTooShort,
}

impl fmt::Display for SlhDsaError {
    /// Writes the message. Constant time; the output takes as long as the formatter does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the signer is not initialized",
            Self::NotForSigning => "initialized for verifying, not signing",
            Self::NotForVerification => "initialized for signing, not verifying",
            Self::ParameterMismatch => "the key is of another parameter set",
            Self::InvalidKeyLength => "the key encoding has the wrong length",
            Self::ContextTooLong => "the context is longer than 255 bytes",
            Self::OutputTooShort => "the signature buffer is too short",
        })
    }
}

impl core::error::Error for SlhDsaError {}
