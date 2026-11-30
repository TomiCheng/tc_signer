# Changelog

All notable changes to `tc_dstu4145` are documented in this file.

## 0.1.0 - 2026-11-30

Initial release.

### Added

- `Dstu4145Signer`, after Bouncy Castle's `Dstu4145Signer`, implementing `Dsa`
  and `DsaInit` of `tc_dsa` for the keys of `tc_ec_key`.
- `Dstu4145KeyPairGenerator`, after Bouncy Castle's
  `Dstu4145KeyPairGenerator`: the public key is Q = −d·G.
- `Dstu4145Curve`, the degree of the field and field elements from bytes,
  implemented for `&F2mCtCurve` of `tc_f2m_curve`.
- `Dstu4145Error`, `#[non_exhaustive]`.

### Compatibility

- The secret e of each signature comes from a `DsaKCalculator`;
  `RandomDsaKCalculator` draws it as Bouncy Castle does, and the same e gives
  the same signature.
- The signing key is a copy, wiped on drop.
