# Changelog

All notable changes to `tc_slh_dsa` are documented in this file.

## 0.1.0 - Unreleased

Initial release.

### Added

- `SlhDsaParameters`, after Bouncy Castle's `SlhDsaParameters`: the twelve SHA2
  and SHAKE parameter sets of FIPS 205.
- `SlhDsaPublicKey` and `SlhDsaPrivateKey`, after Bouncy Castle's key
  parameters: containers of the key encodings, checked by `validate`, which the
  signers' `init` calls. `SlhDsaPrivateKey::from_seeds` computes PK.root from
  the three seeds; the private key wipes itself on drop.
- `SlhDsaKeyGenerationParams` and `SlhDsaKeyPairGenerator`, after Bouncy
  Castle's `SlhDsaKeyPairGenerator`, implementing `KeyPairGenerator` of
  `tc_asym_cipher`.
- `SlhDsaSigner`, after Bouncy Castle's `SlhDsaSigner`, and `HashSlhDsaSigner`,
  after its `HashSlhDsaSigner`, implementing `Signer` and `SignerInit` of
  `tc_signer` for both keys, alone or with a context through
  `ParamsWithContextRef` and `ParamsWithContextOwned`. Hedged signing takes any
  `CryptoRng`; `deterministic` takes PK.seed as opt_rand.
- `Deterministic` and `SlhDsaError`, `#[non_exhaustive]`.

### Compatibility

- A key and its context are given together at `init`, through
  `ParamsWithContextRef` or `ParamsWithContextOwned`, as Bouncy Castle's
  `ParametersWithContext` gives them; an `init` with a bare key keeps the
  current context.
- Keys are built unchecked from their encodings; the signers' `init` checks
  them, where Bouncy Castle checks them on construction. A private key's
  PK.root is taken as given, not recomputed.
- HashSLH-DSA pairs the pre-hash as Bouncy Castle does: SHA-256 or SHAKE128 for
  the 128-bit sets, SHA-512 or SHAKE256 for the others.
- The signatures match Bouncy Castle's and OpenSSL 3.5's test vectors byte for
  byte.
