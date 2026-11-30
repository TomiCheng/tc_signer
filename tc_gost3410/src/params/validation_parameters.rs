/// Bouncy Castle's `Gost3410ValidationParameters`: the start x0 and the increment c of the
/// parameter generation, which reproduce p and q. Procedure 1 uses 32-bit values and procedure 2
/// 64-bit ones, the other pair being zero, as in Bouncy Castle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gost3410ValidationParameters {
    x0: i32,
    c: i32,
    x0_long: i64,
    c_long: i64,
}

impl Gost3410ValidationParameters {
    /// x0 and c of procedure 1. Constant time.
    pub fn new(x0: i32, c: i32) -> Self {
        Self {
            x0,
            c,
            x0_long: 0,
            c_long: 0,
        }
    }

    /// x0 and c of procedure 2. Constant time.
    pub fn new_long(x0: i64, c: i64) -> Self {
        Self {
            x0: 0,
            c: 0,
            x0_long: x0,
            c_long: c,
        }
    }

    /// x0 of procedure 1. Constant time.
    pub fn x0(&self) -> i32 {
        self.x0
    }

    /// c of procedure 1. Constant time.
    pub fn c(&self) -> i32 {
        self.c
    }

    /// x0 of procedure 2. Constant time.
    pub fn x0_long(&self) -> i64 {
        self.x0_long
    }

    /// c of procedure 2. Constant time.
    pub fn c_long(&self) -> i64 {
        self.c_long
    }
}
