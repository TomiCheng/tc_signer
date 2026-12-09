use core::fmt;

/// What can go wrong in a `GenericSigner`. `E` is the error of the asymmetric block cipher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GenericSignerError<E> {
    /// The signer was used before `init`.
    NotInitialized,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify.
    NotForVerifying,
    /// The output is too short for the signature.
    OutputTooShort,
    /// The asymmetric block cipher failed, such as a hash too long for its block.
    Cipher(E),
}

impl<E: fmt::Display> fmt::Display for GenericSignerError<E> {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter's own time aside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::OutputTooShort => f.write_str("the signature output buffer is too short"),
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error> core::error::Error for GenericSignerError<E> {}
