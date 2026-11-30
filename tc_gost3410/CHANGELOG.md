# Changelog

All notable changes to `tc_gost3410` are documented in this file.

## 0.1.0 - Unreleased

Initial release.

### Added

- `Gost3410Parameters` and `Gost3410ValidationParameters`, after Bouncy
  Castle's classes of the same names, checked by `validate`.
- `Gost3410PublicKey` and `Gost3410PrivateKey`, after Bouncy Castle's key
  parameters, checked by `validate`; x is wiped on drop.
- `Gost3410KeyGenerationParams` and `Gost3410KeyPairGenerator`: x of 256 bits
  in `[1, q − 1]` with a NAF weight of at least 64, as Bouncy Castle draws it.
- `Gost3410GroupGenerator`, after Bouncy Castle's
  `Gost3410ParametersGenerator`: procedures A, A', B, B' and C, reading the
  random source as Bouncy Castle does.
- `named_domains`: the CryptoPro-A, CryptoPro-B and CryptoPro-XchA parameter
  sets of RFC 4357.
- `Gost3410Signer`, after Bouncy Castle's `Gost3410Signer`, implementing `Dsa`
  and `DsaInit` of `tc_dsa` for both keys.
- `Gost3410Error` and `Gost3410SignerError`, `#[non_exhaustive]`.

### Compatibility

- `Gost3410GroupGenerator::init` refuses a size other than 512 or 1024 and a
  procedure other than 1 or 2; Bouncy Castle throws only when generating and
  takes every procedure but 1 as 2.
- `Gost3410Parameters::validate` requires odd p and q above 2, q below p and
  a in `[2, p − 1]`, which Bouncy Castle does not check.
- The signer refuses k = 0 as well as k ≥ q, and verification refuses r or s
  of zero, which Bouncy Castle accepts. Otherwise the same random bytes give
  Bouncy Castle's signatures.
- There is no lookup of parameters by CryptoPro OID; `named_domains` gives the
  sets by name.
- `Gost3410PrivateKey` has no `Debug` or `PartialEq`.
