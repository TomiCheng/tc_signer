use crate::ecgost3410::EcGost3410Error;
use alloc::vec;
use alloc::vec::Vec;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{Dsa, DsaInit, DsaKCalculator};
use tc_ec_core::multiplier::{BaseMultiplier, PerCall};
use tc_ec_core::{Curve, FieldElement, Point};
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_modular::{Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::Zeroizing;

/// The elliptic-curve signature of GOST R 34.10-2001 and 34.10-2012, after Bouncy Castle's
/// `ECGost3410Signer`, implementing `Dsa` and `DsaInit` of `tc_dsa`. The keys come from
/// `tc_ec_key`; to sign a whole message, put it under `tc_dsa`'s `Gost3410DigestSigner` with a
/// GOST R 34.11 digest.
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_bigint::PaddedBigUint;
/// use tc_dsa::{Gost3410DigestSigner, RandomDsaKCalculator};
/// use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
/// use tc_ec_signer::EcGost3410Signer;
/// use tc_fp_curve::{FpCtCurve, FpField};
/// use tc_gost3411::Gost3411_2012_256Digest;
/// use tc_signer::{Signer, SignerInit};
///
/// # use num_traits::Num;
/// // The GOST R 34.10-2001 CryptoPro-A parameters of RFC 4357.
/// let int = |text: &str| PaddedBigUint::from_str_radix(text, 10).unwrap();
/// let field = FpField::new(int(
///     "115792089237316195423570985008687907853269984665640564039457584007913129639319",
/// ))?;
/// let curve = FpCtCurve::new(
///     &field,
///     &int("115792089237316195423570985008687907853269984665640564039457584007913129639316"),
///     &int("166"),
///     Some(int("115792089237316195423570985008687907853073762908499243225378155805079068850323")),
///     Some(int("1")),
/// )?;
/// let g = curve.create_point(
///     &int("1"),
///     &int("64033881142927202683649881450433473985931760268884941288852745803908878638612"),
/// )?;
///
/// let mut rng = rand::rng();
/// let mut generator = EcKeyPairGenerator::<&FpCtCurve<'_>, _>::new(&mut rng);
/// generator.init(&EcKeyGenerationParams::new(g))?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // Sign with a random k; the signature is s ‖ r.
/// let gost = || EcGost3410Signer::new(RandomDsaKCalculator::new(rand::rng()));
/// let mut signer = Gost3410DigestSigner::new(gost(), Gost3411_2012_256Digest::default());
/// signer.init(&private_key)?;
/// signer.update(b"hello")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// let mut verifier = Gost3410DigestSigner::new(gost(), Gost3411_2012_256Digest::default());
/// verifier.init(&public_key)?;
/// verifier.update(b"hello")?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The calculator `K` gives k. The message, usually a GOST R 34.11 hash, is read as a
/// little-endian integer e; r = (k·G).x mod n and s = (k·e + d·r) mod n. Initialize it with a
/// key on a constant-time curve, so that neither d nor k leaks.
///
/// Bouncy Castle draws k from the bits of n, refusing only zero; here the calculator draws k in
/// `[1, n − 1]`, such as `tc_dsa`'s `RandomDsaKCalculator`, which gives the same signatures from
/// a uniform k. Each `init` builds an `M` for G, and for Q when verifying; the default
/// [`PerCall`] multiplies as the curve does.
///
/// Constant time in d and k as far as the point multiplication of `M` is; verification is
/// variable time, for public values.
pub struct EcGost3410Signer<C: Curve<Scalar = PaddedBigUint>, K, M = PerCall<C>> {
    k_calculator: K,
    state: Option<State<C, M>>,
}

/// The key `init` took and the Montgomery parameters of n.
struct State<C: Curve<Scalar = PaddedBigUint>, M> {
    key: Key<C, M>,
    params: PaddedMontyParams,
}

/// The private key and the multiplier of G to sign, or the multipliers of G and Q to verify.
enum Key<C: Curve<Scalar = PaddedBigUint>, M> {
    Signing { key: EcPrivateKey<C>, g: M },
    Verifying { g: M, q: M },
}

impl<C: Curve<Scalar = PaddedBigUint>, K> EcGost3410Signer<C, K> {
    /// A signer drawing k from `k_calculator` and multiplying as the curve does, before `init`.
    /// Constant time.
    pub const fn new(k_calculator: K) -> Self {
        Self::with_multiplier(k_calculator)
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> EcGost3410Signer<C, K, M> {
    /// A signer drawing k from `k_calculator` and multiplying with `M`, before `init`. Constant
    /// time.
    pub const fn with_multiplier(k_calculator: K) -> Self {
        Self {
            k_calculator,
            state: None,
        }
    }

    /// Builds the Montgomery parameters of the order of G's curve and takes the key; fails when
    /// there is no order or it is even. Variable time, on the public n alone.
    fn init_key(
        &mut self,
        g: &C::Point,
        key: impl FnOnce() -> Key<C, M>,
    ) -> Result<(), EcGost3410Error> {
        self.state = None;
        let n = g
            .curve()
            .order()
            .cloned()
            .ok_or(EcGost3410Error::MissingOrder)?;
        let n = Odd::new(n).ok_or(EcGost3410Error::MissingOrder)?;
        self.state = Some(State {
            key: key(),
            params: PaddedMontyParams::new(n),
        });
        Ok(())
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> DsaInit<EcPrivateKey<C>>
    for EcGost3410Signer<C, K, M>
{
    type Error = EcGost3410Error;

    /// Keeps a copy of the private key to sign with, whose d is wiped on drop, and builds an `M`
    /// for G. Fails when the curve has no odd order. Variable time, on the public n and G
    /// alone.
    fn init(&mut self, key: &EcPrivateKey<C>) -> Result<(), EcGost3410Error> {
        self.init_key(key.g(), || Key::Signing {
            key: key.clone(),
            g: M::new(key.g().clone()),
        })
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> DsaInit<EcPublicKey<C>>
    for EcGost3410Signer<C, K, M>
{
    type Error = EcGost3410Error;

    /// Builds an `M` for G and one for Q. Fails when the curve has no odd order. Variable time,
    /// only for public values: the key is public.
    fn init(&mut self, key: &EcPublicKey<C>) -> Result<(), EcGost3410Error> {
        self.init_key(key.g(), || Key::Verifying {
            g: M::new(key.g().clone()),
            q: M::new(key.q().clone()),
        })
    }
}

impl<C, K, M> Dsa for EcGost3410Signer<C, K, M>
where
    C: Curve<Scalar = PaddedBigUint>,
    K: DsaKCalculator<PaddedBigUint>,
    M: BaseMultiplier<C>,
{
    type Integer = PaddedBigUint;
    type Error = EcGost3410Error;

    /// n. Panics before `init`. Constant time.
    fn order(&self) -> &PaddedBigUint {
        let state = self.state.as_ref().expect("the signer is initialized");
        state.params.modulus()
    }

    /// Bouncy Castle's `GenerateSignature`: r = (k·G).x mod n and s = (k·e + d·r) mod n, drawing
    /// k again when either is zero. Constant time in d and k as far as the point multiplication
    /// of `M` is; the modular arithmetic is constant time.
    fn generate_signature(
        &mut self,
        message: &[u8],
    ) -> Result<(PaddedBigUint, PaddedBigUint), EcGost3410Error> {
        let state = self.state.as_ref().ok_or(EcGost3410Error::NotInitialized)?;
        let Key::Signing { key, g } = &state.key else {
            return Err(EcGost3410Error::NotForSigning);
        };
        let params = &state.params;
        let n = params.modulus();
        let e = PaddedMontyForm::new(&little_endian(message), params);
        let d = Zeroizing::new(PaddedMontyForm::new(key.d(), params));
        let zero = PaddedBigUint::from(0u8);

        self.k_calculator.init(n, key.d(), message);
        loop {
            let k = Zeroizing::new(self.k_calculator.next_k());
            let x = g
                .multiply(&k)
                .x()
                .expect("k·G is finite for k in [1, n − 1]");
            let r = field_to_integer(&x) % n;
            if r == zero {
                continue;
            }
            let mut sum = Zeroizing::new(PaddedMontyForm::new(&k, params));
            *sum *= &e;
            let mut product = Zeroizing::new(PaddedMontyForm::new(&r, params));
            *product *= &*d;
            *sum += &*product;
            let s = sum.retrieve();
            if s != zero {
                return Ok((r, s));
            }
        }
    }

    /// Bouncy Castle's `VerifySignature`: r and s must be in `[1, n − 1]`, and with v = e⁻¹,
    /// z₁ = s·v and z₂ = −r·v, (z₁·G + z₂·Q).x mod n must be r. An e with no inverse, e ≡ 0 mod
    /// n, does not verify, where Bouncy Castle throws. Variable time, only for public values: the
    /// key, the message and the signature are public.
    fn verify_signature(
        &self,
        message: &[u8],
        r: &PaddedBigUint,
        s: &PaddedBigUint,
    ) -> Result<bool, EcGost3410Error> {
        let state = self.state.as_ref().ok_or(EcGost3410Error::NotInitialized)?;
        let Key::Verifying { g, q } = &state.key else {
            return Err(EcGost3410Error::NotForVerifying);
        };
        let params = &state.params;
        let n = params.modulus();
        let zero = PaddedBigUint::from(0u8);
        if *r == zero || *s == zero || r >= n || s >= n {
            return Ok(false);
        }
        let Some(v) = PaddedMontyForm::new(&little_endian(message), params).invert() else {
            return Ok(false);
        };
        let z1 = (PaddedMontyForm::new(s, params) * &v).retrieve();
        let z2 = (-(PaddedMontyForm::new(r, params) * &v)).retrieve();
        let point = g.multiply(&z1).add(&q.multiply(&z2));
        let Some(x) = point.x() else {
            return Ok(false);
        };
        Ok(field_to_integer(&x) % n == *r)
    }
}

/// Bouncy Castle's `new BigInteger(1, message, bigEndian: false)`: the message as an unsigned
/// little-endian integer. Constant time: it depends on the length alone.
fn little_endian(message: &[u8]) -> PaddedBigUint {
    let reversed: Vec<u8> = message.iter().rev().copied().collect();
    let Ok(value) = <PaddedBigUint as ArrayEncoding<u8>>::from_be(&reversed);
    value
}

/// The integer of a field element's SEC 1 encoding. Constant time: it depends on the length
/// alone.
fn field_to_integer<F: FieldElement>(x: &F) -> PaddedBigUint {
    let mut bytes = Zeroizing::new(vec![0; x.encoded_length()]);
    x.encode_to(&mut bytes);
    let Ok(value) = <PaddedBigUint as ArrayEncoding<u8>>::from_be(&bytes);
    value
}
