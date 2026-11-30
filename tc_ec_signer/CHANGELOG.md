# Changelog

All notable changes to `tc_ec_signer` are documented in this file.

## 0.1.0 - Unreleased

Initial release.

### Added

- `EcdsaSigner`, after Bouncy Castle's `ECDsaSigner`: ECDSA of X9.62.
- `EcGost3410Signer`, after Bouncy Castle's `ECGost3410Signer`: GOST R
  34.10-2001 and 34.10-2012, reading the message as a little-endian integer.
- `EcnrSigner`, after Bouncy Castle's `ECNRSigner`: ECSP-NR and ECVP-NR of
  IEEE P1363.
- Each implements `Dsa` and `DsaInit` of `tc_dsa` for `tc_ec_key`'s keys, over
  any `DsaKCalculator`, and multiplies points with a `BaseMultiplier` of
  `tc_ec_core`, `PerCall` by default, built once per `init`.
- `EcdsaError`, `EcGost3410Error` and `EcnrError`, `#[non_exhaustive]`.

### Compatibility

- GOST and ECNR take k from a `DsaKCalculator` in `[1, n − 1]`, as ECDSA
  does; Bouncy Castle draws k from the bits of n for GOST and an ephemeral key
  pair for ECNR. With the same k, the signatures are the same.
- `EcGost3410Signer` does not verify an e ≡ 0 mod n, where Bouncy Castle
  throws.
- The signing key is a copy, wiped on drop.
