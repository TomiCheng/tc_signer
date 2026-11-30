use crate::{Dstu4145Curve, Dstu4145Error};
use alloc::vec;
use alloc::vec::Vec;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{Dsa, DsaInit, DsaKCalculator};
use tc_ec_core::{FieldElement, Point};
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_modular::{ModAdd, ModMul, NonZero};
use tc_zeroize::Zeroizing;

/// Bouncy Castle's `Dstu4145Signer`: the elliptic-curve signature over GF(2^m) of the Ukrainian
/// DSTU 4145-2002. `K` draws the secret e of each signature; Bouncy Castle draws it at random, as
/// `RandomDsaKCalculator` does. The public key is Q = −d·G; see
/// [`Dstu4145KeyPairGenerator`](crate::Dstu4145KeyPairGenerator). The hash is read as a field
/// element in little-endian order.
///
/// Initialize it with a key on a constant-time curve, so that neither d nor e leaks. The field
/// multiplication of `tc_f2m_curve` is constant time on x86 with PCLMULQDQ and uses tables
/// elsewhere, with the cache-timing side channel it discloses; both the point multiplication and
/// h·x are affected.
pub struct Dstu4145Signer<C: Dstu4145Curve, K> {
    k_calculator: K,
    state: Option<State<C>>,
}

/// The key `init` took, the order of the group and the degree of the field.
struct State<C: Dstu4145Curve> {
    key: Key<C>,
    n: PaddedBigUint,
    field_size: u32,
}

/// The private key to sign or the public key to verify.
enum Key<C: Dstu4145Curve> {
    Signing(EcPrivateKey<C>),
    Verifying(EcPublicKey<C>),
}

impl<C: Dstu4145Curve, K> Dstu4145Signer<C, K> {
    /// A signer drawing e with `k_calculator`, before `init`. Constant time.
    pub const fn new(k_calculator: K) -> Self {
        Self {
            k_calculator,
            state: None,
        }
    }

    /// Takes the order and the degree of the field from the curve of G and keeps the key. Variable
    /// time, on the public domain alone.
    fn init_key(&mut self, g: &C::Point, key: Key<C>) -> Result<(), Dstu4145Error> {
        self.state = None;
        let curve = g.curve();
        let n = curve.order().cloned().ok_or(Dstu4145Error::MissingOrder)?;
        if n == PaddedBigUint::from(0u8) {
            return Err(Dstu4145Error::MissingOrder);
        }
        self.state = Some(State {
            key,
            n,
            field_size: curve.field_size(),
        });
        Ok(())
    }
}

impl<C: Dstu4145Curve, K> DsaInit<EcPrivateKey<C>> for Dstu4145Signer<C, K> {
    type Error = Dstu4145Error;

    /// Keeps a copy of the private key to sign with, whose d is wiped on drop; the curve must have
    /// an order. Variable time, on the public domain alone.
    fn init(&mut self, key: &EcPrivateKey<C>) -> Result<(), Dstu4145Error> {
        self.init_key(key.g(), Key::Signing(key.clone()))
    }
}

impl<C: Dstu4145Curve, K> DsaInit<EcPublicKey<C>> for Dstu4145Signer<C, K> {
    type Error = Dstu4145Error;

    /// Keeps the public key Q = −d·G to verify with; the curve must have an order. Variable time,
    /// on the public domain alone.
    fn init(&mut self, key: &EcPublicKey<C>) -> Result<(), Dstu4145Error> {
        self.init_key(key.g(), Key::Verifying(key.clone()))
    }
}

impl<C, K> Dsa for Dstu4145Signer<C, K>
where
    C: Dstu4145Curve,
    K: DsaKCalculator<PaddedBigUint>,
{
    type Integer = PaddedBigUint;
    type Error = Dstu4145Error;

    /// The order n of the group. Panics before `init`. Constant time.
    fn order(&self) -> &PaddedBigUint {
        &self.state.as_ref().expect("the signer is initialized").n
    }

    /// Bouncy Castle's `GenerateSignature`: h is the field element of the hash, or one when that is
    /// zero; draws e and takes F = (e·G).x, r = h·F cut to one bit less than n has, and s = r·d + e
    /// mod n, drawing again when F, r or s is zero. Constant time in d and e, except for the number
    /// of draws and the side channel of the F2m multiplication above: the modular arithmetic is
    /// constant time, and the point multiplication uses a constant-time curve.
    fn generate_signature(
        &mut self,
        message: &[u8],
    ) -> Result<(PaddedBigUint, PaddedBigUint), Dstu4145Error> {
        let state = self.state.as_ref().ok_or(Dstu4145Error::NotInitialized)?;
        let Key::Signing(key) = &state.key else {
            return Err(Dstu4145Error::NotForSigning);
        };
        let n = NonZero::new(state.n.clone()).expect("init checked n");
        let g = key.g();
        let h = hash_to_element(&g.curve(), state.field_size, message);
        let zero = PaddedBigUint::from(0u8);

        self.k_calculator.init(&state.n, key.d(), message);
        loop {
            let e = Zeroizing::new(self.k_calculator.next_k());
            let Some(fe) = C::multiply(g, &e).normalize().x() else {
                continue;
            };
            if fe.is_zero() {
                continue;
            }
            let r = element_to_integer(&state.n, &h.multiply(&fe));
            if r == zero {
                continue;
            }
            let product = Zeroizing::new(r.mod_mul(key.d(), &n));
            let s = product.mod_add(&e, &n);
            if s != zero {
                return Ok((r, s));
            }
        }
    }

    /// Bouncy Castle's `VerifySignature`: r and s must be in `[1, n − 1]`, R = s·G + r·Q must not
    /// be at infinity, and h·R.x cut to one bit less than n has must be r. Fails after `init` with
    /// a private key. Variable time, only for public values: the key, the message and the signature
    /// are public.
    fn verify_signature(
        &self,
        message: &[u8],
        r: &PaddedBigUint,
        s: &PaddedBigUint,
    ) -> Result<bool, Dstu4145Error> {
        let state = self.state.as_ref().ok_or(Dstu4145Error::NotInitialized)?;
        let Key::Verifying(key) = &state.key else {
            return Err(Dstu4145Error::NotForVerifying);
        };
        let n = &state.n;
        let zero = PaddedBigUint::from(0u8);
        if *r == zero || *s == zero || r >= n || s >= n {
            return Ok(false);
        }
        let g = key.g();
        let h = hash_to_element(&g.curve(), state.field_size, message);
        let point = C::multiply(g, s).add(&C::multiply(key.q(), r)).normalize();
        let Some(x) = point.x() else {
            return Ok(false);
        };
        Ok(element_to_integer(n, &h.multiply(&x)) == *r)
    }
}

/// Bouncy Castle's `Hash2FieldElement`: the hash read as a little-endian integer, cut to m bits and
/// made a field element, or one when that is zero. Variable time, only for public values: the hash
/// is public.
fn hash_to_element<C: Dstu4145Curve>(curve: &C, field_size: u32, hash: &[u8]) -> C::Field {
    let length = curve.one().encoded_length();
    let mut bytes = vec![0u8; length];
    for (byte, input) in bytes.iter_mut().rev().zip(hash) {
        *byte = *input;
    }
    keep_low_bits(&mut bytes, field_size as usize);
    let element = curve
        .element(&bytes)
        .expect("m bits fit the field's encoding");
    if element.is_zero() {
        curve.one()
    } else {
        element
    }
}

/// Bouncy Castle's `FieldElement2Integer`: the integer of a field element, cut to one bit less than
/// n has. Constant time as far as the encoding of the element is: it branches on lengths alone.
fn element_to_integer<F: FieldElement>(n: &PaddedBigUint, element: &F) -> PaddedBigUint {
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; element.encoded_length()]);
    element.encode_to(&mut bytes);
    keep_low_bits(&mut bytes, n.bits() as usize - 1);
    let Ok(value) = PaddedBigUint::from_be(&bytes);
    value
}

/// Bouncy Castle's `Truncate`: keeps the low `bits` bits of the big-endian `bytes`. Constant time:
/// it branches on the length alone.
fn keep_low_bits(bytes: &mut [u8], bits: usize) {
    let length = bytes.len();
    for (index, byte) in bytes.iter_mut().enumerate() {
        let low = (length - 1 - index) * 8;
        if low >= bits {
            *byte = 0;
        } else if bits - low < 8 {
            *byte &= (1u8 << (bits - low)) - 1;
        }
    }
}
