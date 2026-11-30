use core::fmt;

/// What the GOST R 34.10-94 parameters, keys and generators turn down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Gost3410Error {
    /// Generating was asked for before `init`.
    NotInitialized,
    /// p is not an odd number above 2.
    InvalidModulus,
    /// q is not an odd number above 2 and below p.
    InvalidOrder,
    /// a is not in `[2, p − 1]`.
    InvalidGenerator,
    /// The public y is not in `[1, p − 1]`.
    InvalidPublicKey,
    /// The private x is not in `[1, q − 1]`, or has more than 256 bits.
    InvalidPrivateKey,
    /// The group generator supports 512 and 1024 bits alone.
    InvalidSize,
    /// The group generator's procedures are 1, the 16-bit A and B, and 2, the 32-bit A' and B'.
    InvalidProcedure,
}

impl fmt::Display for Gost3410Error {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the formatter
    /// decides how long the writing takes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "the generator is not initialized",
            Self::InvalidModulus => "p must be an odd number above 2",
            Self::InvalidOrder => "q must be an odd number above 2 and below p",
            Self::InvalidGenerator => "a must lie in [2, p - 1]",
            Self::InvalidPublicKey => "Invalid y for GOST3410 public key",
            Self::InvalidPrivateKey => "Invalid x for GOST3410 private key",
            Self::InvalidSize => "Ooops! key size 512 or 1024 bit.",
            Self::InvalidProcedure => "the procedure must be 1 or 2",
        })
    }
}

impl core::error::Error for Gost3410Error {}
