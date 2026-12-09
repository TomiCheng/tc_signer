# tc_rsa_signer

[![crates.io](https://img.shields.io/crates/v/tc_rsa_signer.svg)](https://crates.io/crates/tc_rsa_signer)
[![docs.rs](https://docs.rs/tc_rsa_signer/badge.svg)](https://docs.rs/tc_rsa_signer)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

RSA signatures after Bouncy Castle: PKCS#1 v1.5, PSS, X9.31 and ISO/IEC 9796-2
with message recovery, implementing the contracts of
[`tc_signer`](https://crates.io/crates/tc_signer) over the RSA engine of
[`tc_rsa`](https://crates.io/crates/tc_rsa). Needs `std`, no `unsafe`, Rust
1.85 or later.

## Types

- `RsaDigestSigner` — PKCS#1 v1.5 over a DER `DigestInfo`, or over one the caller built.
- `PssSigner` — RSASSA-PSS, hashing the message or taking a prehash.
- `X931Signer` — ANSI X9.31.
- `Iso9796d2Signer` — ISO/IEC 9796-2 scheme 1, with message recovery.
- `Iso9796d2PssSigner` — ISO/IEC 9796-2 schemes 2 and 3, with message recovery and a salt.
- `GenericSigner` — a hash through any asymmetric block cipher, as in NONEwithRSA.
- `Mgf1`, `XofMgf` — the mask generation functions of PSS.
- `iso_trailers` — the ISO/IEC 10118 trailer codes of X9.31 and ISO 9796-2.
- `RsaDigestSignerError`, `PssSignerError`, `X931SignerError`, `Iso9796d2Error`, `GenericSignerError` — what the signers turn down.

## Traits

- `MaskGenerator` — a mask generation function for `PssSigner`.

Every signer implements `Signer` and `SignerInit` of `tc_signer`, for a
private key to sign and a public key to verify; the ISO 9796-2 signers also
implement `SignerWithRecovery`.

## Features

None; the crate always uses `std`.

## Usage

```rust
let sha256 = AlgorithmIdentifier::with_null("2.16.840.1.101.3.4.2.1".parse()?);
let mut signer = RsaDigestSigner::new(RsaEngine::new(), Sha256Digest::new(), sha256);
signer.init(&private_key)?;
signer.update(b"attack at dawn")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
signer.init(&public_key)?;
signer.update(b"attack at dawn")?;
assert!(signer.verify_signature(&signature[..length])?);
```

## Security

Signing is constant time as far as the RSA engine and the digest are; the
encodings branch on public lengths alone. Verification is variable time, for
public values, and compares without an early exit. The rustdoc of each method
states its timing.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
