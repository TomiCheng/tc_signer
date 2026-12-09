use core::fmt;

/// What can go wrong in an `Iso9796d2Signer` or an `Iso9796d2PssSigner`. `E` is the error of
/// the RSA engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Iso9796d2Error<E> {
    /// The signer was used before `init`.
    NotInitialized,
    /// The signer was initialized with a public key, and asked to sign.
    NotForSigning,
    /// The signer was initialized with a private key, and asked to verify or recover.
    NotForVerifying,
    /// The digest has no ISO/IEC 10118 code to name it in the trailer; the implicit trailer
    /// needs none.
    NoTrailer,
    /// The key is too short for the hash, the salt and the trailer.
    KeyTooSmall,
    /// The signature holds no ISO 9796-2 block.
    MalformedSignature,
    /// The signature names a digest in its trailer, and the signer's digest has no code to
    /// compare it with.
    UnrecognisedTrailer,
    /// The trailer of the signature names another digest.
    TrailerMismatch(u16),
    /// The signature to verify is not the one given to `update_with_recovered_message`.
    DifferentSignature,
    /// The RSA engine failed.
    Cipher(E),
}

impl<E: fmt::Display> fmt::Display for Iso9796d2Error<E> {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// formatter's own time aside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInitialized => f.write_str("the signer is not initialized"),
            Self::NotForSigning => f.write_str("signing requires a private key"),
            Self::NotForVerifying => f.write_str("verification requires a public key"),
            Self::NoTrailer => f.write_str("no valid trailer"),
            Self::KeyTooSmall => f.write_str("key too small for the digest and salt"),
            Self::MalformedSignature => f.write_str("malformed signature"),
            Self::UnrecognisedTrailer => f.write_str("unrecognised hash in signature"),
            Self::TrailerMismatch(trailer) => {
                write!(
                    f,
                    "signer initialised with wrong digest for trailer {trailer}"
                )
            }
            Self::DifferentSignature => {
                f.write_str("updateWithRecoveredMessage called on different signature")
            }
            Self::Cipher(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error> core::error::Error for Iso9796d2Error<E> {}
