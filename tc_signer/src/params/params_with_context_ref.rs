use core::fmt;

/// A key with a borrowed context string, as Bouncy Castle's
/// `ParametersWithContext`.
///
/// The context is data signed along with the message, for domain separation,
/// as in ML-DSA and SLH-DSA; a verifier must give the same context. A signer
/// that accepts it implements [`SignerInit`](crate::SignerInit) for this type
/// and takes the context at initialization, with the key. Nothing is validated
/// here: the signer checks the key and the context's length when it is
/// initialized.
///
/// Constant time: no method inspects the context.
///
/// # Example
///
/// ```
/// use tc_signer::ParamsWithContextRef;
///
/// let key = [0x42u8; 32];
/// let params = ParamsWithContextRef::new(&key, b"my-app");
/// assert_eq!(params.context(), b"my-app");
/// ```
pub struct ParamsWithContextRef<'a, TParams: ?Sized> {
    params: &'a TParams,
    context: &'a [u8],
}

impl<'a, TParams: ?Sized> ParamsWithContextRef<'a, TParams> {
    /// Borrows `params` and `context` without validating them.
    /// Constant time: stores the references without inspecting them.
    pub const fn new(params: &'a TParams, context: &'a [u8]) -> Self {
        Self { params, context }
    }

    /// Returns the inner parameters, usually a key. Constant time.
    pub const fn params(&self) -> &'a TParams {
        self.params
    }

    /// Returns the context bytes. Constant time: does not inspect them.
    pub const fn context(&self) -> &'a [u8] {
        self.context
    }
}

impl<TParams: ?Sized> Clone for ParamsWithContextRef<'_, TParams> {
    /// Copies the two references. Constant time.
    fn clone(&self) -> Self {
        *self
    }
}

impl<TParams: ?Sized> Copy for ParamsWithContextRef<'_, TParams> {}

impl<TParams: fmt::Debug + ?Sized> fmt::Debug for ParamsWithContextRef<'_, TParams> {
    /// Writes the inner parameters as their `Debug` does and the context's
    /// length. Constant time with respect to the context, which it never
    /// reads; the inner `Debug` and the formatter set the rest of its timing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParamsWithContextRef")
            .field("params", &self.params)
            .field("context_len", &self.context.len())
            .finish()
    }
}
