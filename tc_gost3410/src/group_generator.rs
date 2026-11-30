use crate::math::{next_int, next_long, random_bits};
use crate::{Gost3410Error, Gost3410Parameters, Gost3410ValidationParameters};
use alloc::vec;
use rand_core::CryptoRng;
use tc_bigint::{BigUint, PaddedBigUint};
use tc_modular::{ModPow, NonZero};

/// Bouncy Castle's `Gost3410ParametersGenerator`, named after DH's `DhGroupGenerator`: the
/// procedures of Appendix A of GOST R 34.10-94. Procedure 1 uses the 16-bit linear congruential
/// generator, procedure A for 512 bits and B for 1024 bits, and procedure 2 the 32-bit one, A' and
/// B'; procedure C then finds the generator a. The random source is given at construction and read
/// as Bouncy Castle reads it, so the same random bytes give the same group.
pub struct Gost3410GroupGenerator<R> {
    rng: R,
    settings: Option<(u32, u32)>,
}

impl<R> Gost3410GroupGenerator<R> {
    /// A generator taking its randomness from `rng`, before `init`. Constant time.
    pub fn new(rng: R) -> Self {
        Self {
            rng,
            settings: None,
        }
    }

    /// Bouncy Castle's `Init`: the bits of p, 512 or 1024, and the procedure, 1 or 2. Fails on any
    /// other value; Bouncy Castle throws only when generating, and takes every procedure but 1 as
    /// 2. Constant time.
    pub fn init(&mut self, size: u32, procedure: u32) -> Result<(), Gost3410Error> {
        self.settings = None;
        if size != 512 && size != 1024 {
            return Err(Gost3410Error::InvalidSize);
        }
        if procedure != 1 && procedure != 2 {
            return Err(Gost3410Error::InvalidProcedure);
        }
        self.settings = Some((size, procedure));
        Ok(())
    }
}

impl<R: CryptoRng> Gost3410GroupGenerator<R> {
    /// Bouncy Castle's `GenerateParameters`: reads x0 and c, generates p and q, finds a with
    /// procedure C, and attaches x0 and c as the validation data. Variable time, only for public
    /// values: the group is public.
    pub fn generate_group(&mut self) -> Result<Gost3410Parameters, Gost3410Error> {
        let (size, procedure) = self.settings.ok_or(Gost3410Error::NotInitialized)?;
        let rng: &mut dyn CryptoRng = &mut self.rng;
        let (p, q, validation) = if procedure == 1 {
            let x0 = next_int(&mut *rng);
            let c = next_int(&mut *rng);
            let (y0, increment) = short_start(&mut *rng, x0, c);
            let lcg = Lcg::short(increment);
            let (p, q) = primes(&lcg, size, y0);
            (p, q, Gost3410ValidationParameters::new(x0, c))
        } else {
            let x0 = next_long(&mut *rng);
            let c = next_long(&mut *rng);
            let (y0, increment) = long_start(&mut *rng, x0, c);
            let lcg = Lcg::long(increment);
            let (p, q) = primes(&lcg, size, y0);
            (p, q, Gost3410ValidationParameters::new_long(x0, c))
        };
        let a = procedure_c(&mut *rng, &p, &q);
        Ok(Gost3410Parameters::new(
            PaddedBigUint::from(p),
            PaddedBigUint::from(q),
            PaddedBigUint::from(a),
        )
        .with_validation(validation))
    }
}

/// The linear congruential generator y ← (y·a + c) mod 2^bits of a procedure, and its smallest
/// prime.
struct Lcg {
    bits: u32,
    multiplier: u64,
    increment: u64,
    min_prime: u64,
}

impl Lcg {
    /// The 16-bit generator of procedures A and B. Constant time.
    fn short(increment: u64) -> Self {
        Self {
            bits: 16,
            multiplier: 19381,
            increment,
            min_prime: 0x8003,
        }
    }

    /// The 32-bit generator of procedures A' and B'. Constant time.
    fn long(increment: u64) -> Self {
        Self {
            bits: 32,
            multiplier: 97781173,
            increment,
            min_prime: 0x8000_000B,
        }
    }

    /// The next value. Constant time.
    fn next(&self, y: u64) -> u64 {
        let modulus = 1u128 << self.bits;
        ((u128::from(y) * u128::from(self.multiplier) + u128::from(self.increment)) % modulus)
            as u64
    }

    /// Steps 5 to 8 of Bouncy Castle: `count` values from y0 put together as Y = Σ yⱼ·2^(bits·j),
    /// with the next start y_count. Variable time, only for the public parameters.
    fn block(&self, y0: u64, count: u32) -> (BigUint, u64) {
        let mut y = y0;
        let mut sum = BigUint::from(0u8);
        for j in 0..count {
            sum += BigUint::from(y) << (self.bits * j);
            y = self.next(y);
        }
        (sum, y)
    }
}

/// The check of x0 and c for procedures A and B, in Bouncy Castle's 16-bit form: x0 in `[0, 65536]`
/// and c in `[2, 65536]`, or read again. Variable time, only for the public parameters.
fn short_start(rng: &mut dyn CryptoRng, mut x0: i32, mut c: i32) -> (u64, u64) {
    while !(0..=65536).contains(&x0) {
        x0 = next_int(rng) / 32768;
    }
    while !(0..=65536).contains(&c) || c / 2 == 0 {
        c = next_int(rng) / 32768 + 1;
    }
    (x0 as u64, c as u64)
}

/// The check of x0 and c for procedures A' and B', in Bouncy Castle's 32-bit form: x0 in `[0,
/// 2^32]` and c in `[2, 2^32]`, or read again. Variable time, only for the public parameters.
fn long_start(rng: &mut dyn CryptoRng, mut x0: i64, mut c: i64) -> (u64, u64) {
    const LIMIT: i64 = 4_294_967_296;
    while !(0..=LIMIT).contains(&x0) {
        x0 = i64::from(next_int(rng)) * 2;
    }
    while !(0..=LIMIT).contains(&c) || c / 2 == 0 {
        c = i64::from(next_int(rng)) * 2 + 1;
    }
    (x0 as u64, c as u64)
}

/// Procedure A, or A', for 512 bits and procedure B, or B', for 1024 bits, giving p and q. Variable
/// time, only for the public parameters.
fn primes(lcg: &Lcg, size: u32, y0: u64) -> (BigUint, BigUint) {
    if size == 512 {
        let (_, p, q) = procedure_a(lcg, y0, 512);
        (p, q)
    } else {
        procedure_b(lcg, y0)
    }
}

/// Whether 2^exponent mod modulus is 1. Variable time, only for the public parameters.
fn two_power_is_one(exponent: &BigUint, modulus: &BigUint) -> bool {
    let modulus = NonZero::new(modulus.clone()).expect("a candidate prime is not zero");
    BigUint::from(2u8).mod_pow(exponent, &modulus) == BigUint::from(1u8)
}

/// Bouncy Castle's `procedure_A` and `procedure_Aa`: primes p[m] = N·p[m+1] + 1 built up from the
/// smallest, giving the next start y0, p[0] of `size` bits and p[1]. Variable time, only for the
/// public parameters.
fn procedure_a(lcg: &Lcg, mut y0: u64, size: u32) -> (u64, BigUint, BigUint) {
    let mut t = vec![size];
    while *t.last().expect("t starts with size") > lcg.bits {
        let half = t.last().expect("t is not empty") / 2;
        t.push(half);
    }
    let s = t.len() - 1;
    let mut p = vec![BigUint::from(0u8); s + 1];
    p[s] = BigUint::from(lcg.min_prime);
    for m in (0..s).rev() {
        let rm = t[m] / lcg.bits;
        'step6: loop {
            let (ym, next) = lcg.block(y0, rm);
            y0 = next;
            let one = BigUint::from(1u8);
            let mut n = (one.clone() << (t[m] - 1)) / &p[m + 1]
                + (ym << (t[m] - 1)) / (p[m + 1].clone() << (lcg.bits * rm));
            if n.bit(0) {
                n += 1u32;
            }
            loop {
                let product = &n * &p[m + 1];
                if product.bits() > t[m] {
                    continue 'step6;
                }
                let candidate = &product + 1u32;
                if two_power_is_one(&product, &candidate) && !two_power_is_one(&n, &candidate) {
                    p[m] = candidate;
                    break;
                }
                n += 2u32;
            }
            break;
        }
    }
    let p1 = p.swap_remove(1);
    let p0 = p.swap_remove(0);
    (y0, p0, p1)
}

/// Bouncy Castle's `procedure_B` and `procedure_Bb`: a 256-bit q and a 512-bit Q from procedure A,
/// then a 1024-bit prime p = q·Q·N + 1, giving p and q. Variable time, only for the public
/// parameters.
fn procedure_b(lcg: &Lcg, y0: u64) -> (BigUint, BigUint) {
    const TP: u32 = 1024;
    let (y0, q, _) = procedure_a(lcg, y0, 256);
    let (mut y0, big_q, _) = procedure_a(lcg, y0, 512);
    let qq = &q * &big_q;
    let count = TP / lcg.bits;
    'step3: loop {
        let (y, next) = lcg.block(y0, count);
        y0 = next;
        let one = BigUint::from(1u8);
        let mut n = (one << (TP - 1)) / &qq + (y << (TP - 1)) / (qq.clone() << 1024);
        if n.bit(0) {
            n += 1u32;
        }
        loop {
            let product = &qq * &n;
            if product.bits() > TP {
                continue 'step3;
            }
            let p = &product + 1u32;
            if two_power_is_one(&product, &p) && !two_power_is_one(&(&q * &n), &p) {
                return (p, q);
            }
            n += 2u32;
        }
    }
}

/// Bouncy Castle's `procedure_C`: draws a d of the bits of p and, when 1 < d < p − 1, gives a =
/// d^((p − 1) / q) mod p unless it is 1. Variable time, only for public values: the generator it
/// makes is public.
fn procedure_c(rng: &mut dyn CryptoRng, p: &BigUint, q: &BigUint) -> BigUint {
    let one = BigUint::from(1u8);
    let p_minus_one = p - &one;
    let exponent = p_minus_one.clone() / q;
    let modulus = NonZero::new(p.clone()).expect("p is not zero");
    loop {
        let d = BigUint::from(random_bits(rng, p.bits()));
        if d > one && d < p_minus_one {
            let a = d.mod_pow(&exponent, &modulus);
            if a != one {
                return a;
            }
        }
    }
}
