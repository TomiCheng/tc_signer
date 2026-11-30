use alloc::vec;
use rand_core::CryptoRng;
use tc_bigint::{ArrayEncoding, Limb, PaddedBigUint, Word};
use tc_zeroize::Zeroize;

/// Bouncy Castle's `WNafUtilities.GetNafWeight`: the number of nonzero digits in the NAF of k, the
/// one bits of 3k XOR k, computed limb by limb with the carry. Constant time: it goes through every
/// limb.
pub(crate) fn naf_weight(limbs: &[Limb]) -> u32 {
    let (mut top, mut carry, mut weight): (Word, Word, u32) = (0, 0, 0);
    for limb in limbs {
        let x = limb.to_word();
        let doubled = (x << 1) | top;
        top = x >> (Word::BITS - 1);
        let (sum, low) = doubled.overflowing_add(x);
        let (sum, high) = sum.overflowing_add(carry);
        carry = Word::from(low) + Word::from(high);
        weight += (sum ^ x).count_ones();
    }
    weight + (top + carry).count_ones()
}

/// Bouncy Castle's `new BigInteger(bits, random)`: ⌈bits / 8⌉ random bytes read in big-endian
/// order, without the excess bits of the top byte. The drawn bytes are wiped after use. Constant
/// time: it depends on the length alone.
pub(crate) fn random_bits(rng: &mut dyn CryptoRng, bits: u32) -> PaddedBigUint {
    let length = bits.div_ceil(8) as usize;
    let mut bytes = vec![0u8; length];
    rng.fill_bytes(&mut bytes);
    if let Some(first) = bytes.first_mut() {
        *first &= 0xFF >> (length as u32 * 8 - bits);
    }
    let Ok(value) = PaddedBigUint::from_be(&bytes);
    bytes.zeroize();
    value
}

/// Bouncy Castle's `SecureRandom.NextInt`: 4 random bytes read as a big-endian signed integer.
/// Variable time, only for generating public parameters.
pub(crate) fn next_int(rng: &mut dyn CryptoRng) -> i32 {
    let mut bytes = [0u8; 4];
    rng.fill_bytes(&mut bytes);
    i32::from_be_bytes(bytes)
}

/// Bouncy Castle's `SecureRandom.NextLong`: 8 random bytes read as a big-endian signed integer.
/// Variable time, only for generating public parameters.
pub(crate) fn next_long(rng: &mut dyn CryptoRng) -> i64 {
    let mut bytes = [0u8; 8];
    rng.fill_bytes(&mut bytes);
    i64::from_be_bytes(bytes)
}
