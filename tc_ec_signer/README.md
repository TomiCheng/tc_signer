# tc_ec_signer

[![crates.io](https://img.shields.io/crates/v/tc_ec_signer.svg)](https://crates.io/crates/tc_ec_signer)
[![docs.rs](https://docs.rs/tc_ec_signer/badge.svg)](https://docs.rs/tc_ec_signer)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

The elliptic-curve signatures of Bouncy Castle that sign a hash: ECDSA of
X9.62, GOST R 34.10-2001 and 34.10-2012, and ECNR of IEEE P1363. Each
implements `Dsa` of [`tc_dsa`](https://crates.io/crates/tc_dsa) over the keys
of [`tc_ec_key`](https://crates.io/crates/tc_ec_key). `no_std` with `alloc`, no
`unsafe`, Rust 1.85 or later.

## Types

- `EcdsaSigner` — ECDSA, after Bouncy Castle's `ECDsaSigner`.
- `EcGost3410Signer` — GOST R 34.10, after Bouncy Castle's `ECGost3410Signer`.
- `EcnrSigner` — ECNR, after Bouncy Castle's `ECNRSigner`.
- `EcdsaError`, `EcGost3410Error`, `EcnrError` — what each signer turns down.

## Traits

Each signer implements `Dsa` and `DsaInit` of `tc_dsa` for both keys, over any
`DsaKCalculator` for k and any `BaseMultiplier` of `tc_ec_core` for the point
multiplication. To sign a whole message, put ECDSA or ECNR under `tc_dsa`'s
`DsaDigestSigner` and GOST under its `Gost3410DigestSigner`.

## Features

None; the crate always uses `alloc`.

## Usage

```rust
let ecdsa = EcdsaSigner::new(HMacDsaKCalculator::new(Sha256Digest::new()));
let mut signer = DsaDigestSigner::new(ecdsa, Sha256Digest::new());
signer.init(&private_key)?;
signer.update(b"hello")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
```

## Security

Use keys on a constant-time curve of `tc_fp_curve` or `tc_f2m_curve`, and
prefer `HMacDsaKCalculator` for k. Signing is constant time in the private
value and k as far as the curve's point multiplication is; verification is
variable time, for public values.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
