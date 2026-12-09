//! Bouncy Castle's `IsoTrailers`: the ISO/IEC 10118 codes that name the digest in the trailer
//! of an X9.31 or ISO 9796-2 signature.

/// The implicit trailer, which names no digest.
pub const TRAILER_IMPLICIT: u16 = 0xBC;
/// RIPEMD-160.
pub const TRAILER_RIPEMD160: u16 = 0x31CC;
/// RIPEMD-128.
pub const TRAILER_RIPEMD128: u16 = 0x32CC;
/// SHA-1.
pub const TRAILER_SHA1: u16 = 0x33CC;
/// SHA-256.
pub const TRAILER_SHA256: u16 = 0x34CC;
/// SHA-512.
pub const TRAILER_SHA512: u16 = 0x35CC;
/// SHA-384.
pub const TRAILER_SHA384: u16 = 0x36CC;
/// Whirlpool.
pub const TRAILER_WHIRLPOOL: u16 = 0x37CC;
/// SHA-224.
pub const TRAILER_SHA224: u16 = 0x38CC;
/// SHA-512/224.
pub const TRAILER_SHA512_224: u16 = 0x39CC;
/// SHA-512/256.
pub const TRAILER_SHA512_256: u16 = 0x40CC;

/// Bouncy Castle's `GetTrailer`: the trailer of the digest named `name`, ignoring case as its
/// `AlgorithmName` does, or `None` for a digest without a code. Variable time: only for public
/// values, as the name is.
pub fn trailer(name: &str) -> Option<u16> {
    [
        ("RIPEMD128", TRAILER_RIPEMD128),
        ("RIPEMD160", TRAILER_RIPEMD160),
        ("SHA-1", TRAILER_SHA1),
        ("SHA-224", TRAILER_SHA224),
        ("SHA-256", TRAILER_SHA256),
        ("SHA-384", TRAILER_SHA384),
        ("SHA-512", TRAILER_SHA512),
        ("SHA-512/224", TRAILER_SHA512_224),
        ("SHA-512/256", TRAILER_SHA512_256),
        ("Whirlpool", TRAILER_WHIRLPOOL),
    ]
    .into_iter()
    .find(|(known, _)| known.eq_ignore_ascii_case(name))
    .map(|(_, trailer)| trailer)
}

/// The length of the trailer that ends `block`: 1 for 0xBC, or else 2 for a digest code, which
/// must be `digest_trailer`. Variable time: only for public values, as the signature block is.
pub(crate) fn trailer_length<E>(
    block: &[u8],
    digest_trailer: Option<u16>,
) -> Result<usize, crate::Iso9796d2Error<E>> {
    let last = block[block.len() - 1];
    if last == TRAILER_IMPLICIT as u8 {
        return Ok(1);
    }
    let found = u16::from_be_bytes([block[block.len() - 2], last]);
    match digest_trailer {
        None => Err(crate::Iso9796d2Error::UnrecognisedTrailer),
        Some(trailer) if trailer != found => Err(crate::Iso9796d2Error::TrailerMismatch(found)),
        Some(_) => Ok(2),
    }
}
