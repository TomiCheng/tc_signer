use core::fmt;

/// What can go wrong in an `X931Signer`. `E` is the error of the RSA engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum X931SignerError<E> {
    /// The signer was used before `init`.
    NotInitialized,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify.
    NotForVerifying,
    /// The digest has no ISO/IEC 10118 code to name it in the trailer; the implicit trailer
    /// needs none.
    NoTrailer,
    /// The key is too short for the hash and the trailer.
    KeyTooSmall,
    /// The output is shorter than the modulus. The message is kept, to sign again into a
    /// larger output.
    OutputTooShort,
    /// The RSA engine failed, such as when a modulus whose length is not a whole number of
    /// bytes leaves the block larger than the modulus.
    Cipher(E),
}

impl<E: fmt::Display> fmt::Display for X931SignerError<E> {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter's own time aside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::NoTrailer => f.write_str("no valid trailer"),
            Self::KeyTooSmall => f.write_str("key too small for the digest"),
            Self::OutputTooShort => f.write_str("the signature output buffer is too short"),
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error> core::error::Error for X931SignerError<E> {}
