use std::vec;
use tc_digest::{Digest, Xof};

/// The mask generation function of PSS, filling `mask` from `seed`. Bouncy Castle chooses at
/// run time by whether the digest of the MGF is an XOF; here the type chooses, [`Mgf1`] or
/// [`XofMgf`].
pub trait MaskGenerator {
    /// Fills `mask` from `seed`. Both implementations in this crate are constant time, as far
    /// as their digest is.
    fn generate(&mut self, seed: &[u8], mask: &mut [u8]);
}

/// MGF1 of RFC 8017 B.2.1: H(seed ‖ C) for a big-endian 32-bit counter C, concatenated and cut
/// to length.
pub struct Mgf1<D> {
    digest: D,
}

impl<D> Mgf1<D> {
    /// MGF1 over `digest`. Constant time.
    pub fn new(digest: D) -> Self {
        Self { digest }
    }
}

impl<D: Digest> MaskGenerator for Mgf1<D> {
    /// Bouncy Castle's `MaskGeneratorFunction1`. Constant time as far as the digest is: it loops
    /// on lengths alone.
    fn generate(&mut self, seed: &[u8], mask: &mut [u8]) {
        self.digest.reset();
        let mut block = vec![0u8; self.digest.digest_size()];
        for (counter, chunk) in (0u32..).zip(mask.chunks_mut(block.len())) {
            self.digest.update(seed);
            self.digest.update(&counter.to_be_bytes());
            self.digest.do_final(&mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

/// An XOF as the mask, as RFC 8702 uses SHAKE in PSS: the first bytes of XOF(seed).
pub struct XofMgf<X> {
    xof: X,
}

impl<X> XofMgf<X> {
    /// `xof` as the mask generation function. Constant time.
    pub fn new(xof: X) -> Self {
        Self { xof }
    }
}

impl<X: Xof> MaskGenerator for XofMgf<X> {
    /// Bouncy Castle's `MaskGeneratorFunction` given an `IXof`. Constant time as far as the XOF
    /// is.
    fn generate(&mut self, seed: &[u8], mask: &mut [u8]) {
        self.xof.reset();
        self.xof.update(seed);
        self.xof.output_final(mask);
    }
}
