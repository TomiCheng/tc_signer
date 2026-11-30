use alloc::vec;
use tc_bigint::PaddedBigUint;
use tc_ec_core::{Curve, Point};
use tc_f2m_curve::F2mCtCurve;

/// A curve DSTU 4145 can use: a constant-time curve over GF(2^m) that reports m and makes a field
/// element from bytes, to bring the hash into the field. `tc_ec_core` has neither, so this trait
/// adds them.
pub trait Dstu4145Curve: Curve<Scalar = PaddedBigUint> {
    /// The degree m of the field, Bouncy Castle's `FieldSize`. Variable time, only for public
    /// values: m is public.
    fn field_size(&self) -> u32;

    /// The field element of ⌈m / 8⌉ big-endian bytes; `None` when the bytes are not of that length
    /// or exceed m bits. Constant time, except for whether it fails.
    fn element(&self, bytes: &[u8]) -> Option<Self::Field>;
}

impl Dstu4145Curve for &F2mCtCurve {
    /// `tc_f2m_curve` does not expose m, so it is probed through `create_point`, which refuses a
    /// coordinate of more than m bits: going down from the top bit of the ⌈m / 8⌉ bytes, the first
    /// bit that fits is m − 1. Variable time, only for public values: m is public.
    fn field_size(&self) -> u32 {
        let length = self.field_element_encoding_length();
        let zero = vec![0u8; length];
        let top = 8 * length as u32;
        (1..=8)
            .map(|offset| top - offset)
            .find(|&bit| {
                let mut x = zero.clone();
                x[length - 1 - bit as usize / 8] = 1 << (bit % 8);
                F2mCtCurve::create_point(self, &x, &zero).is_ok()
            })
            .map(|bit| bit + 1)
            .expect("an F2m field has a top bit within its last byte")
    }

    /// Takes x from a point of `create_point`, which does not check the curve; `tc_f2m_curve`
    /// exposes no other way. Constant time, except for whether it fails.
    fn element(&self, bytes: &[u8]) -> Option<Self::Field> {
        let zero = vec![0u8; bytes.len()];
        F2mCtCurve::create_point(self, bytes, &zero).ok()?.x()
    }
}
