/// The hash family of an SLH-DSA parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    Sha2,
    Shake,
}

/// Bouncy Castle's `SlhDsaParameters` and `SlhDsaParameterSet`: the twelve parameter sets of
/// FIPS 205, as constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaParameters {
    name: &'static str,
    family: Family,
    n: usize,
    d: usize,
    a: usize,
    k: usize,
    h: usize,
}

macro_rules! set {
    ($name:literal, $family:ident, $n:expr, $d:expr, $a:expr, $k:expr, $h:expr) => {
        SlhDsaParameters {
            name: $name,
            family: Family::$family,
            n: $n,
            d: $d,
            a: $a,
            k: $k,
            h: $h,
        }
    };
}

impl SlhDsaParameters {
    /// SLH-DSA-SHA2-128s.
    pub const SHA2_128S: Self = set!("SLH-DSA-SHA2-128s", Sha2, 16, 7, 12, 14, 63);
    /// SLH-DSA-SHAKE-128s.
    pub const SHAKE_128S: Self = set!("SLH-DSA-SHAKE-128s", Shake, 16, 7, 12, 14, 63);
    /// SLH-DSA-SHA2-128f.
    pub const SHA2_128F: Self = set!("SLH-DSA-SHA2-128f", Sha2, 16, 22, 6, 33, 66);
    /// SLH-DSA-SHAKE-128f.
    pub const SHAKE_128F: Self = set!("SLH-DSA-SHAKE-128f", Shake, 16, 22, 6, 33, 66);
    /// SLH-DSA-SHA2-192s.
    pub const SHA2_192S: Self = set!("SLH-DSA-SHA2-192s", Sha2, 24, 7, 14, 17, 63);
    /// SLH-DSA-SHAKE-192s.
    pub const SHAKE_192S: Self = set!("SLH-DSA-SHAKE-192s", Shake, 24, 7, 14, 17, 63);
    /// SLH-DSA-SHA2-192f.
    pub const SHA2_192F: Self = set!("SLH-DSA-SHA2-192f", Sha2, 24, 22, 8, 33, 66);
    /// SLH-DSA-SHAKE-192f.
    pub const SHAKE_192F: Self = set!("SLH-DSA-SHAKE-192f", Shake, 24, 22, 8, 33, 66);
    /// SLH-DSA-SHA2-256s.
    pub const SHA2_256S: Self = set!("SLH-DSA-SHA2-256s", Sha2, 32, 8, 14, 22, 64);
    /// SLH-DSA-SHAKE-256s.
    pub const SHAKE_256S: Self = set!("SLH-DSA-SHAKE-256s", Shake, 32, 8, 14, 22, 64);
    /// SLH-DSA-SHA2-256f.
    pub const SHA2_256F: Self = set!("SLH-DSA-SHA2-256f", Sha2, 32, 17, 9, 35, 68);
    /// SLH-DSA-SHAKE-256f.
    pub const SHAKE_256F: Self = set!("SLH-DSA-SHAKE-256f", Shake, 32, 17, 9, 35, 68);

    /// All twelve sets.
    pub const ALL: [Self; 12] = [
        Self::SHA2_128S,
        Self::SHAKE_128S,
        Self::SHA2_128F,
        Self::SHAKE_128F,
        Self::SHA2_192S,
        Self::SHAKE_192S,
        Self::SHA2_192F,
        Self::SHAKE_192F,
        Self::SHA2_256S,
        Self::SHAKE_256S,
        Self::SHA2_256F,
        Self::SHAKE_256F,
    ];

    /// The name, such as "SLH-DSA-SHA2-128s". Constant time.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The security parameter n, the length in bytes of a seed and of a node. Constant time.
    pub const fn n(&self) -> usize {
        self.n
    }

    /// The length in bytes of the public key PK.seed ‖ PK.root. Constant time.
    pub const fn public_key_length(&self) -> usize {
        2 * self.n
    }

    /// The length in bytes of the private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root. Constant time.
    pub const fn private_key_length(&self) -> usize {
        4 * self.n
    }

    /// The length in bytes of the signature R ‖ SIG_FORS ‖ SIG_HT. Constant time.
    pub const fn signature_length(&self) -> usize {
        (1 + self.k * (1 + self.a) + self.h + self.d * self.wots_len()) * self.n
    }

    /// The hash family. Constant time.
    pub(crate) const fn family(&self) -> Family {
        self.family
    }

    /// d, the layers of the hypertree. Constant time.
    pub(crate) const fn d(&self) -> usize {
        self.d
    }

    /// a, the height of a FORS tree. Constant time.
    pub(crate) const fn a(&self) -> usize {
        self.a
    }

    /// k, the number of FORS trees. Constant time.
    pub(crate) const fn k(&self) -> usize {
        self.k
    }

    /// h, the height of the hypertree. Constant time.
    pub(crate) const fn h(&self) -> usize {
        self.h
    }

    /// h′ = h/d, the height of an XMSS tree. Constant time.
    pub(crate) const fn h_prime(&self) -> usize {
        self.h / self.d
    }

    /// len1 of WOTS+: lg w = 4, so len1 = 2n and len2 = 3. Constant time.
    pub(crate) const fn wots_len1(&self) -> usize {
        2 * self.n
    }

    /// len of WOTS+, len1 + len2. Constant time.
    pub(crate) const fn wots_len(&self) -> usize {
        self.wots_len1() + 3
    }
}
