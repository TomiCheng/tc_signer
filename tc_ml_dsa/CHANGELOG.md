# Changelog

All notable changes to `tc_ml_dsa` are documented in this file.

## 0.1.0 - 2026-12-07

Initial release.

### Added

- `MlDsaParameters`, after Bouncy Castle's `MLDsaParameters`: ML-DSA-44,
  ML-DSA-65 and ML-DSA-87 of FIPS 204.
- `MlDsaPublicKey` and `MlDsaPrivateKey`, after Bouncy Castle's key
  parameters: containers of the key encodings, checked by `validate`, which the
  signers' `init` calls. `MlDsaPrivateKey::from_seed` derives a key from its
  32-byte seed and keeps the seed; the private key wipes itself on drop.
- `MlDsaKeyGenerationParams` and `MlDsaKeyPairGenerator`, after Bouncy Castle's
  `MLDsaKeyPairGenerator`, implementing `KeyPairGenerator` of `tc_asym_cipher`.
- `MlDsaSigner`, after Bouncy Castle's `MLDsaSigner`, and `HashMlDsaSigner`,
  after its `HashMLDsaSigner` with SHA-512, implementing `Signer` and
  `SignerInit` of `tc_signer` for both keys, alone or with a context through
  `ParamsWithContextRef` and `ParamsWithContextOwned`. Hedged signing takes any
  `CryptoRng`; `deterministic` fixes rnd at zero.
- `Deterministic` and `MlDsaError`, `#[non_exhaustive]`.

### Compatibility

- A key and its context are given together at `init`, through
  `ParamsWithContextRef` or `ParamsWithContextOwned`, as Bouncy Castle's
  `ParametersWithContext` gives them; an `init` with a bare key keeps the
  current context.
- Keys are built unchecked from their encodings; the signers' `init` checks
  them, where Bouncy Castle checks them on construction.
- The signatures match Bouncy Castle's and OpenSSL 3.5's test vectors byte for
  byte.
