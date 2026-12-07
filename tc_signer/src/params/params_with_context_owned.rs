use alloc::vec::Vec;
use core::fmt;
use tc_zeroize::{Zeroize, ZeroizeOnDrop};

/// A key with an owned context string, as Bouncy Castle's
/// `ParametersWithContext`.
///
/// Available with the `alloc` feature. The context is data signed along with
/// the message, for domain separation, as in ML-DSA and SLH-DSA; a verifier
/// must give the same context. A signer that accepts it implements
/// [`SignerInit`](crate::SignerInit) for this type and takes the context at
/// initialization, with the key. Construction moves both values rather than
/// copying them, and nothing is validated here: the signer checks the key and
/// the context's length when it is initialized.
///
/// Drop wipes the context; the inner parameters wipe themselves when their
/// type does. With `TParams: Zeroize`, [`zeroize`](Zeroize::zeroize) wipes
/// both. The context is not secret, but is wiped to keep one rule, as the IV
/// of a block mode's parameters is.
///
/// Constant time: no method inspects the context.
///
/// # Example
///
/// ```
/// use tc_signer::ParamsWithContextOwned;
///
/// let params = ParamsWithContextOwned::new([0x42u8; 32], b"my-app".to_vec());
/// assert_eq!(params.context(), b"my-app");
/// ```
pub struct ParamsWithContextOwned<TParams> {
    params: TParams,
    context: Vec<u8>,
}

impl<TParams> ParamsWithContextOwned<TParams> {
    /// Takes ownership of `params` and `context` without validating them.
    /// Constant time: moves the values without inspecting them.
    pub const fn new(params: TParams, context: Vec<u8>) -> Self {
        Self { params, context }
    }

    /// Returns the inner parameters, usually a key. Constant time.
    pub const fn params(&self) -> &TParams {
        &self.params
    }

    /// Returns the context bytes without copying them. Constant time: does
    /// not inspect them.
    pub fn context(&self) -> &[u8] {
        &self.context
    }
}

impl<TParams: Clone> Clone for ParamsWithContextOwned<TParams> {
    /// Clones the inner parameters and the context. Constant time when the
    /// inner `clone` is; the copy takes time in the context's public length.
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            context: self.context.clone(),
        }
    }
}

impl<TParams: Zeroize> Zeroize for ParamsWithContextOwned<TParams> {
    /// Overwrites the inner parameters and the context. Constant time when the
    /// inner `zeroize` is.
    fn zeroize(&mut self) {
        self.params.zeroize();
        self.context.zeroize();
    }
}

impl<TParams> Drop for ParamsWithContextOwned<TParams> {
    /// Wipes the context; the inner parameters are dropped after it and wipe
    /// themselves when their type does. Constant time.
    fn drop(&mut self) {
        self.context.zeroize();
    }
}

impl<TParams: ZeroizeOnDrop> ZeroizeOnDrop for ParamsWithContextOwned<TParams> {}

impl<TParams: fmt::Debug> fmt::Debug for ParamsWithContextOwned<TParams> {
    /// Writes the inner parameters as their `Debug` does and the context's
    /// length. Constant time with respect to the context, which it never
    /// reads; the inner `Debug` and the formatter set the rest of its timing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParamsWithContextOwned")
            .field("params", &self.params)
            .field("context_len", &self.context.len())
            .finish()
    }
}
