# tc_signer

A Rust workspace for digital signatures after Bouncy Castle. It holds
`tc_signer`, the contracts that every signature algorithm implements, the
Rust form of Bouncy Castle's `ISigner` and `ISignerWithRecovery`, `tc_dsa`,
the contracts and shared parts of the DSA family, and the signature
algorithms built on them, from the DSA of FIPS 186 and the RSA signatures to
the post-quantum ML-DSA and SLH-DSA. Each crate is published separately and keeps its own
README and changelog.

[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

## Crates

| Crate | Version | Description |
| --- | --- | --- |
| [`tc_signer`](tc_signer) | [![crates.io](https://img.shields.io/crates/v/tc_signer.svg)](https://crates.io/crates/tc_signer) [![docs.rs](https://docs.rs/tc_signer/badge.svg)](https://docs.rs/tc_signer) | The `Signer`, `SignerInit` and `SignerWithRecovery` contracts, the Rust form of Bouncy Castle's `ISigner` and `ISignerWithRecovery`. `no_std`, no allocator, no dependencies, no `unsafe`. The traits make no timing promise; each signer states its own. |
| [`tc_dsa`](tc_dsa) | [![crates.io](https://img.shields.io/crates/v/tc_dsa.svg)](https://crates.io/crates/tc_dsa) [![docs.rs](https://docs.rs/tc_dsa/badge.svg)](https://docs.rs/tc_dsa) | The DSA family's `Dsa`, `DsaInit`, `DsaKCalculator` and `DsaEncoding` contracts after Bouncy Castle's `IDsa`, the `DsaDigestSigner` and `Gost3410DigestSigner` that put an algorithm under `Signer`, the random and RFC 6979 k calculators, and the DER and plain encodings. `no_std` with `alloc`, no `unsafe`. The digest signers are constant time as far as the algorithm and the digest are; the encodings are variable time, for public signatures. |
| [`tc_dsa_signer`](tc_dsa_signer) | [![crates.io](https://img.shields.io/crates/v/tc_dsa_signer.svg)](https://crates.io/crates/tc_dsa_signer) [![docs.rs](https://docs.rs/tc_dsa_signer/badge.svg)](https://docs.rs/tc_dsa_signer) | DSA of FIPS 186 after Bouncy Castle: domain parameters and keys, group generation by FIPS 186-2 and 186-3, key pair generation, and `DsaSigner`, which implements `Dsa` of `tc_dsa`. `no_std` with `alloc`, no `unsafe`. Signing and key generation are constant time in the private value and k; verification, the checks and group generation are variable time, for public values. |
| [`tc_ec_signer`](tc_ec_signer) | [![crates.io](https://img.shields.io/crates/v/tc_ec_signer.svg)](https://crates.io/crates/tc_ec_signer) [![docs.rs](https://docs.rs/tc_ec_signer/badge.svg)](https://docs.rs/tc_ec_signer) | ECDSA, GOST R 34.10 and ECNR after Bouncy Castle, each implementing `Dsa` of `tc_dsa` over the keys of `tc_ec_key`. `no_std` with `alloc`, no `unsafe`. Signing is constant time in the private value and k as far as the curve's point multiplication is; verification is variable time, for public values. |
| [`tc_gost3410`](tc_gost3410) | [![crates.io](https://img.shields.io/crates/v/tc_gost3410.svg)](https://crates.io/crates/tc_gost3410) [![docs.rs](https://docs.rs/tc_gost3410/badge.svg)](https://docs.rs/tc_gost3410) | GOST R 34.10-94 after Bouncy Castle: parameters and keys, group generation by procedures A, A', B, B' and C, the CryptoPro parameter sets, key pair generation, and `Gost3410Signer`, which implements `Dsa` of `tc_dsa`. `no_std` with `alloc`, no `unsafe`. Signing and key generation are constant time in the private value and k; verification, the checks and group generation are variable time, for public values. |
| [`tc_dstu4145`](tc_dstu4145) | [![crates.io](https://img.shields.io/crates/v/tc_dstu4145.svg)](https://crates.io/crates/tc_dstu4145) [![docs.rs](https://docs.rs/tc_dstu4145/badge.svg)](https://docs.rs/tc_dstu4145) | DSTU 4145-2002 over GF(2^m) after Bouncy Castle: `Dstu4145Signer`, which implements `Dsa` of `tc_dsa` over the keys of `tc_ec_key`, and the key pair generator. `no_std` with `alloc`, no `unsafe`. Signing is constant time in the private value and e as far as `tc_f2m_curve`'s field multiplication is, which has a cache-timing side channel off x86 with PCLMULQDQ; verification is variable time, for public values. |
| [`tc_ml_dsa`](tc_ml_dsa) | [![crates.io](https://img.shields.io/crates/v/tc_ml_dsa.svg)](https://crates.io/crates/tc_ml_dsa) [![docs.rs](https://docs.rs/tc_ml_dsa/badge.svg)](https://docs.rs/tc_ml_dsa) | ML-DSA of FIPS 204 and HashML-DSA after Bouncy Castle: the three parameter sets, keys, key pair generation, and `MlDsaSigner` and `HashMlDsaSigner`, which implement `Signer` of `tc_signer` with or without a context. `no_std` with `alloc`, no `unsafe`. Signing is variable time as FIPS 204 is, in the rejection-sampling rounds and what each reveals; verification is variable time, for public values. |
| [`tc_slh_dsa`](tc_slh_dsa) | [![crates.io](https://img.shields.io/crates/v/tc_slh_dsa.svg)](https://crates.io/crates/tc_slh_dsa) [![docs.rs](https://docs.rs/tc_slh_dsa/badge.svg)](https://docs.rs/tc_slh_dsa) | SLH-DSA of FIPS 205 and HashSLH-DSA after Bouncy Castle: the twelve parameter sets, keys, key pair generation, and `SlhDsaSigner` and `HashSlhDsaSigner`, which implement `Signer` of `tc_signer` with or without a context. `no_std` with `alloc`, no `unsafe`. Signing is constant time in the private seeds; verification is variable time, for public values. |
| [`tc_rsa_signer`](tc_rsa_signer) | [![crates.io](https://img.shields.io/crates/v/tc_rsa_signer.svg)](https://crates.io/crates/tc_rsa_signer) [![docs.rs](https://docs.rs/tc_rsa_signer/badge.svg)](https://docs.rs/tc_rsa_signer) | RSA signatures after Bouncy Castle: PKCS#1 v1.5 `RsaDigestSigner`, `PssSigner`, `X931Signer`, the ISO/IEC 9796-2 signers with message recovery, and `GenericSigner`, each implementing `Signer` of `tc_signer` over the RSA engine of `tc_rsa`. Needs `std`, no `unsafe`. Signing is constant time as far as the RSA engine and the digest are; verification is variable time, for public values. |

## Requirements

Rust 1.85 or later, edition 2024. Every crate but `tc_rsa_signer` builds
without `std`; `tc_signer` needs no allocator, and `tc_dsa`, `tc_dsa_signer`,
`tc_ec_signer`, `tc_gost3410`, `tc_dstu4145`, `tc_ml_dsa` and `tc_slh_dsa`
always use `alloc`. `tc_rsa_signer` needs `std`, for the DER encoding of
`DigestInfo` through `tc_asn1`.

Rust 1.85 is the earliest compiler for edition 2024, and it is guaranteed for
every build in this workspace, tests included. Besides `tc_*` crates, the
libraries depend only on `rand_core` and `num-traits`, and the tests on
`rand`, all of which build on 1.85. The workspace lock tracks the
latest dependency releases, so CI on stable tests what a user on a current
toolchain resolves.

## Workspace checks

```text
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo doc --locked --no-deps --all-features
```

CI additionally runs these on Linux x64, i686 and ARM64, macOS ARM64, and
Windows x64, runs the tests on Rust 1.85.0, checks the `wasm32-unknown-unknown`
and `aarch64-unknown-none` targets, the latter without `tc_rsa_signer`, and each crate's dependency set on each
target, and verifies the package archives. See
[.github/workflows/ci.yml](.github/workflows/ci.yml).

Before a release, check each archive and run publication validation from a
committed checkout:

```text
cargo package -p <crate> --list --locked
cargo publish -p <crate> --dry-run --locked
```

Publish in dependency order: `tc_signer`, then `tc_dsa`, then
`tc_dsa_signer`, `tc_ec_signer`, `tc_gost3410` and `tc_dstu4145`;
`tc_ml_dsa`, `tc_slh_dsa` and `tc_rsa_signer` need only `tc_signer` first. The archive must
include both license texts, the crate README, the changelog, the source and,
for every crate but `tc_signer`, the integration tests, and no `target/` or
other build artifacts.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
