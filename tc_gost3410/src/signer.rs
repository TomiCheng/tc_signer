use crate::math::random_bits;
use crate::{Gost3410Parameters, Gost3410PrivateKey, Gost3410PublicKey, Gost3410SignerError};
use alloc::vec::Vec;
use rand_core::CryptoRng;
use tc_bigint::{ArrayEncoding, PaddedBigUint};
use tc_dsa::{Dsa, DsaInit};
use tc_modular::{Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::{Zeroize, Zeroizing};

/// Bouncy Castle's `Gost3410Signer`: GOST R 34.10-94. The message, usually a GOST R 34.11 hash, is
/// read as a little-endian integer m; r = (a^k mod p) mod q and s = (k·m + x·r) mod q, with k drawn
/// from `R`.
///
/// k is read as Bouncy Castle reads it, random bytes of the bits of q in big-endian order, but zero
/// is refused as well; Bouncy Castle refuses only values of q or more.
pub struct Gost3410Signer<R> {
    rng: R,
    state: Option<State>,
}

/// The key `init` took and the Montgomery parameters of p and q.
struct State {
    key: Key,
    p: PaddedMontyParams,
    q: PaddedMontyParams,
}

/// The private key to sign or the public key to verify.
enum Key {
    Signing(Gost3410PrivateKey),
    Verifying(Gost3410PublicKey),
}

impl<R> Gost3410Signer<R> {
    /// A signer drawing k from `rng`, before `init`. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, state: None }
    }

    /// Builds the Montgomery parameters of p and q and takes the key. Variable time, on the public
    /// parameters alone.
    fn init_key(
        &mut self,
        params: &Gost3410Parameters,
        key: Key,
    ) -> Result<(), Gost3410SignerError> {
        let odd = |value: &PaddedBigUint| {
            Odd::new(value.clone()).expect("validate checked that p and q are odd")
        };
        self.state = Some(State {
            key,
            p: PaddedMontyParams::new(odd(params.p())),
            q: PaddedMontyParams::new(odd(params.q())),
        });
        Ok(())
    }
}

impl<R> DsaInit<Gost3410PrivateKey> for Gost3410Signer<R> {
    type Error = Gost3410SignerError;

    /// Checks the key with `Gost3410PrivateKey::validate` and keeps a copy of it, whose x is wiped
    /// on drop. Stays uninitialized on failure. Constant time in x: it tells only whether the key
    /// passes; the parameters are checked as public values.
    fn init(&mut self, key: &Gost3410PrivateKey) -> Result<(), Gost3410SignerError> {
        self.state = None;
        key.validate().map_err(Gost3410SignerError::InvalidKey)?;
        self.init_key(key.params(), Key::Signing(key.clone()))
    }
}

impl<R> DsaInit<Gost3410PublicKey> for Gost3410Signer<R> {
    type Error = Gost3410SignerError;

    /// Checks the key with `Gost3410PublicKey::validate`. Stays uninitialized on failure. Variable
    /// time, only for public values: the key is public.
    fn init(&mut self, key: &Gost3410PublicKey) -> Result<(), Gost3410SignerError> {
        self.state = None;
        key.validate().map_err(Gost3410SignerError::InvalidKey)?;
        self.init_key(key.params(), Key::Verifying(key.clone()))
    }
}

impl<R: CryptoRng> Dsa for Gost3410Signer<R> {
    type Integer = PaddedBigUint;
    type Error = Gost3410SignerError;

    /// q. Panics before `init`. Constant time.
    fn order(&self) -> &PaddedBigUint {
        let state = self.state.as_ref().expect("the signer is initialized");
        state.q.modulus()
    }

    /// Bouncy Castle's `GenerateSignature`: r = (a^k mod p) mod q and s = (k·m + x·r) mod q.
    /// Constant time in x and k: the exponentiation, the modular multiplications and the addition
    /// do not branch on them; only the number of draws of k shows in the timing, and it is
    /// independent of the final k.
    fn generate_signature(
        &mut self,
        message: &[u8],
    ) -> Result<(PaddedBigUint, PaddedBigUint), Gost3410SignerError> {
        let state = self
            .state
            .as_ref()
            .ok_or(Gost3410SignerError::NotInitialized)?;
        let Key::Signing(key) = &state.key else {
            return Err(Gost3410SignerError::NotForSigning);
        };
        let params = key.params();
        let q = params.q();
        let zero = PaddedBigUint::from(0u8);
        let k = loop {
            let mut k = random_bits(&mut self.rng, q.bits());
            if k != zero && &k < q {
                break Zeroizing::new(k);
            }
            k.zeroize();
        };
        let power = Zeroizing::new(PaddedMontyForm::new(params.a(), &state.p).pow(&k));
        let r = power.retrieve() % q;
        let m = PaddedMontyForm::new(&little_endian(message), &state.q);
        let mut sum = Zeroizing::new(PaddedMontyForm::new(&k, &state.q));
        *sum *= &m;
        let mut product = Zeroizing::new(PaddedMontyForm::new(key.x(), &state.q));
        *product *= &PaddedMontyForm::new(&r, &state.q);
        *sum += &*product;
        Ok((r, sum.retrieve()))
    }

    /// Bouncy Castle's `VerifySignature`: with v = m^(q − 2), z₁ = s·v and z₂ = (q − r)·v, (a^z₁ ·
    /// y^z₂ mod p) mod q must be r. r and s must be in `[1, q − 1]`; Bouncy Castle takes zero as
    /// well. Variable time, only for public values: the key, the message and the signature are
    /// public.
    fn verify_signature(
        &self,
        message: &[u8],
        r: &PaddedBigUint,
        s: &PaddedBigUint,
    ) -> Result<bool, Gost3410SignerError> {
        let state = self
            .state
            .as_ref()
            .ok_or(Gost3410SignerError::NotInitialized)?;
        let Key::Verifying(key) = &state.key else {
            return Err(Gost3410SignerError::NotForVerifying);
        };
        let params = key.params();
        let q = params.q();
        let zero = PaddedBigUint::from(0u8);
        if *r == zero || *s == zero || r >= q || s >= q {
            return Ok(false);
        }
        let exponent = q.clone() - PaddedBigUint::from(2u8);
        let v = PaddedMontyForm::new(&little_endian(message), &state.q).pow_vartime(&exponent);
        let z1 = (PaddedMontyForm::new(s, &state.q) * &v).retrieve();
        let z2 = (-(PaddedMontyForm::new(r, &state.q) * &v)).retrieve();
        let left = PaddedMontyForm::new(params.a(), &state.p).pow_vartime(&z1);
        let right = PaddedMontyForm::new(key.y(), &state.p).pow_vartime(&z2);
        let u = (left * &right).retrieve() % q;
        Ok(u == *r)
    }
}

/// Bouncy Castle's `new BigInteger(1, message, bigEndian: false)`: the message as an unsigned
/// little-endian integer. Constant time: it depends on the length alone.
fn little_endian(message: &[u8]) -> PaddedBigUint {
    let reversed: Vec<u8> = message.iter().rev().copied().collect();
    let Ok(value) = PaddedBigUint::from_be(&reversed);
    value
}
