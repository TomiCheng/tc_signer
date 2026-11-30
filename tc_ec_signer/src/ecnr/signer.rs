use crate::ecnr::EcnrError;
use alloc::vec;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{Dsa, DsaInit, DsaKCalculator};
use tc_ec_core::multiplier::{BaseMultiplier, PerCall};
use tc_ec_core::{Curve, FieldElement, Point};
use tc_ec_key::{EcPrivateKey, EcPublicKey};
use tc_modular::{Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::Zeroizing;

/// ECNR, the elliptic-curve Nyberg-Rueppel signature (ECSP-NR and ECVP-NR of IEEE P1363), after
/// Bouncy Castle's `ECNRSigner`, implementing `Dsa` and `DsaInit` of `tc_dsa`. The keys come from
/// `tc_ec_key`, and a `tc_dsa` k calculator gives the k of each signature.
///
/// Like ECDSA it signs a hash; to sign a whole message, put it under `tc_dsa`'s
/// `DsaDigestSigner`:
///
/// ```
/// use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
/// use tc_dsa::{DsaDigestSigner, RandomDsaKCalculator};
/// use tc_ec_key::{EcKeyGenerationParams, EcKeyPairGenerator};
/// use tc_ec_signer::EcnrSigner;
/// use tc_fp_curve::FpCtCurve;
/// use tc_fp_curve::named_curves::SECP256R1;
/// use tc_sha::Sha256Digest;
/// use tc_signer::{Signer, SignerInit};
///
/// // Alice makes a key pair on a constant-time curve.
/// let field = SECP256R1.field();
/// let curve = SECP256R1.ct_curve(&field);
/// let g = SECP256R1.ct_generator(&curve);
/// let mut rng = rand::rng();
/// let mut generator = EcKeyPairGenerator::<&FpCtCurve<'_>, _>::new(&mut rng);
/// generator.init(&EcKeyGenerationParams::new(g))?;
/// let (public_key, private_key) = generator.generate_key_pair()?;
///
/// // She signs the SHA-256 of the message with her private key, k drawn at random each time...
/// let ecnr = || EcnrSigner::new(RandomDsaKCalculator::new(rand::rng()));
/// let mut signer = DsaDigestSigner::new(ecnr(), Sha256Digest::new());
/// signer.init(&private_key)?;
/// signer.update(b"attack at dawn")?;
/// let mut signature = vec![0; signer.max_signature_size()];
/// let length = signer.generate_signature(&mut signature)?;
///
/// // ...and Bob checks it with her public key.
/// let mut verifier = DsaDigestSigner::new(ecnr(), Sha256Digest::new());
/// verifier.init(&public_key)?;
/// verifier.update(b"attack at dawn")?;
/// assert!(verifier.verify_signature(&signature[..length])?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The calculator `K` gives the k of each signature. Initialize it with a key on a
/// constant-time curve, so that neither d nor k leaks.
///
/// Bouncy Castle draws an ephemeral key pair with `ECKeyPairGenerator`; here, as for ECDSA, the
/// k calculator draws k. Each `init` builds an `M` for G, and for Q when verifying, so that
/// signing or verifying many times with one key shares their tables. `M` defaults to
/// [`PerCall`], which multiplies as the curve does.
///
/// Constant time in d and k as far as the point multiplication of `M` is; verification is
/// variable time, for public values.
pub struct EcnrSigner<C: Curve<Scalar = PaddedBigUint>, K, M = PerCall<C>> {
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

impl<C: Curve<Scalar = PaddedBigUint>, K> EcnrSigner<C, K> {
    /// A signer drawing k from `k_calculator` and multiplying as the curve does, before `init`.
    /// Constant time.
    pub const fn new(k_calculator: K) -> Self {
        Self::with_multiplier(k_calculator)
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> EcnrSigner<C, K, M> {
    /// A signer drawing k from `k_calculator` and multiplying with `M`, before `init`. Constant
    /// time.
    pub const fn with_multiplier(k_calculator: K) -> Self {
        Self {
            k_calculator,
            state: None,
        }
    }

    /// Builds the Montgomery parameters of the order of G's curve and takes the key. Variable
    /// time, on the public n and G alone.
    fn init_key(&mut self, g: &C::Point, key: impl FnOnce() -> Key<C, M>) -> Result<(), EcnrError> {
        self.state = None;
        let n = g.curve().order().cloned().ok_or(EcnrError::MissingOrder)?;
        let n = Odd::new(n).ok_or(EcnrError::MissingOrder)?;
        self.state = Some(State {
            key: key(),
            params: PaddedMontyParams::new(n),
        });
        Ok(())
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> DsaInit<EcPrivateKey<C>>
    for EcnrSigner<C, K, M>
{
    type Error = EcnrError;

    /// Keeps a copy of the private key to sign with, whose d is wiped on drop, and builds an `M`
    /// for G. Fails when the curve has no odd order. Variable time, on the public n and G
    /// alone.
    fn init(&mut self, key: &EcPrivateKey<C>) -> Result<(), EcnrError> {
        self.init_key(key.g(), || Key::Signing {
            key: key.clone(),
            g: M::new(key.g().clone()),
        })
    }
}

impl<C: Curve<Scalar = PaddedBigUint>, K, M: BaseMultiplier<C>> DsaInit<EcPublicKey<C>>
    for EcnrSigner<C, K, M>
{
    type Error = EcnrError;

    /// Builds an `M` for G and one for Q. Fails when the curve has no odd order. Variable time,
    /// only for public values: the key is public.
    fn init(&mut self, key: &EcPublicKey<C>) -> Result<(), EcnrError> {
        self.init_key(key.g(), || Key::Verifying {
            g: M::new(key.g().clone()),
            q: M::new(key.q().clone()),
        })
    }
}

impl<C, K, M> Dsa for EcnrSigner<C, K, M>
where
    C: Curve<Scalar = PaddedBigUint>,
    K: DsaKCalculator<PaddedBigUint>,
    M: BaseMultiplier<C>,
{
    type Integer = PaddedBigUint;
    type Error = EcnrError;

    /// n. Panics before `init`. Constant time.
    fn order(&self) -> &PaddedBigUint {
        let state = self.state.as_ref().expect("the signer is initialized");
        state.params.modulus()
    }

    /// Bouncy Castle's `GenerateSignature`, ECSP-NR of IEEE P1363: r = ((k·G).x + e) mod n,
    /// drawing k again when r is zero, and s = (k − r·d) mod n. e is the whole `message`, of no
    /// more bits than n. Constant time in d and k as far as the point multiplication of `M` is;
    /// the modular arithmetic is constant time.
    fn generate_signature(
        &mut self,
        message: &[u8],
    ) -> Result<(PaddedBigUint, PaddedBigUint), EcnrError> {
        let state = self.state.as_ref().ok_or(EcnrError::NotInitialized)?;
        let Key::Signing { key, g } = &state.key else {
            return Err(EcnrError::NotForSigning);
        };
        let params = &state.params;
        let n = params.modulus();
        let e = message_integer(n, message)?;
        let e = PaddedMontyForm::new(&(&e % n), params);
        let d = Zeroizing::new(PaddedMontyForm::new(key.d(), params));
        let zero = PaddedBigUint::from(0u8);

        self.k_calculator.init(n, key.d(), message);
        loop {
            let k = Zeroizing::new(self.k_calculator.next_k());
            let x = g
                .multiply(&k)
                .x()
                .expect("k·G is finite for k in [1, n − 1]");
            let mut sum = PaddedMontyForm::new(&(field_to_integer(&x) % n), params);
            sum += &e;
            let r = sum.retrieve();
            if r == zero {
                continue;
            }

            let rd = Zeroizing::new(PaddedMontyForm::new(&r, params) * &*d);
            let difference = Zeroizing::new(PaddedMontyForm::new(&k, params) - &*rd);
            return Ok((r, difference.retrieve()));
        }
    }

    /// Bouncy Castle's `VerifySignature`, ECVP-NR of IEEE P1363: whether (r − P.x) mod n is e,
    /// with P = s·G + r·Q. Gives `Ok(false)` when r is not in `[1, n − 1]`, s is not in
    /// `[0, n − 1]` or P is at infinity, and an error when the message has more bits than n, as
    /// Bouncy Castle does. Variable time, only for public values: the key, the message and the
    /// signature are public.
    fn verify_signature(
        &self,
        message: &[u8],
        r: &PaddedBigUint,
        s: &PaddedBigUint,
    ) -> Result<bool, EcnrError> {
        let state = self.state.as_ref().ok_or(EcnrError::NotInitialized)?;
        let Key::Verifying { g, q } = &state.key else {
            return Err(EcnrError::NotForVerifying);
        };
        let params = &state.params;
        let n = params.modulus();
        let e = message_integer(n, message)?;
        let zero = PaddedBigUint::from(0u8);
        if *r == zero || r >= n || s >= n {
            return Ok(false);
        }

        let point = g.multiply(s).add(&q.multiply(r));
        let Some(x) = point.x() else {
            return Ok(false);
        };
        let x = PaddedMontyForm::new(&(field_to_integer(&x) % n), params);
        let t = (PaddedMontyForm::new(r, params) - &x).retrieve();
        Ok(t == e)
    }
}

/// Bouncy Castle's `new BigInteger(1, message)`: the whole message as a big-endian integer, of
/// no more bits than n. Variable time, only for public values: it reads the public hash.
fn message_integer(n: &PaddedBigUint, message: &[u8]) -> Result<PaddedBigUint, EcnrError> {
    let Ok(e) = <PaddedBigUint as ArrayEncoding<u8>>::from_be(message);
    if e.bits() > n.bits() {
        return Err(EcnrError::InputTooLarge);
    }
    Ok(e)
}

/// The integer of a field element's SEC 1 encoding. Constant time in the element.
fn field_to_integer<F: FieldElement>(x: &F) -> PaddedBigUint {
    let mut bytes = Zeroizing::new(vec![0; x.encoded_length()]);
    x.encode_to(&mut bytes);
    let Ok(value) = <PaddedBigUint as ArrayEncoding<u8>>::from_be(&bytes);
    value
}
