use crate::poly::Q;

const Q_INV: i64 = 58728449;

/// Bouncy Castle's `MontgomeryReduce`: a·2⁻³² mod q for |a| ≤ 2³¹·q. Constant time.
pub(crate) fn montgomery_reduce(a: i64) -> i32 {
    let t = a.wrapping_mul(Q_INV) as i32;
    ((a - i64::from(t) * i64::from(Q)) >> 32) as i32
}

/// Bouncy Castle's `Reduce32`: reduces to −6283009 ≤ r ≤ 6283008. Constant time.
pub(crate) fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Bouncy Castle's `ConditionalAddQ`: adds q to a negative value. Constant time.
pub(crate) fn conditional_add_q(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}
