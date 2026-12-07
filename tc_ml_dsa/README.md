# tc_ml_dsa

[![crates.io](https://img.shields.io/crates/v/tc_ml_dsa.svg)](https://crates.io/crates/tc_ml_dsa)
[![docs.rs](https://docs.rs/tc_ml_dsa/badge.svg)](https://docs.rs/tc_ml_dsa)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

ML-DSA of FIPS 204 and HashML-DSA with SHA-512, after Bouncy Castle's
`MLDsaSigner` and `HashMLDsaSigner`, implementing the contracts of
[`tc_signer`](https://crates.io/crates/tc_signer). A pure software
implementation. `no_std` with `alloc`, no `unsafe`, Rust 1.85 or later.

## Types

- `MlDsaParameters` — ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- `MlDsaPublicKey`, `MlDsaPrivateKey` — the key encodings, checked by `validate`; the private key keeps its seed when it has one and wipes itself on drop.
- `MlDsaKeyGenerationParams`, `MlDsaKeyPairGenerator` — key pair generation from a 32-byte seed.
- `MlDsaSigner` — pure ML-DSA.
- `HashMlDsaSigner` — HashML-DSA, which signs the message's SHA-512.
- `Deterministic` — the random source of deterministic signing.
- `MlDsaError` — what the keys and signers turn down.

## Traits

Both signers implement `Signer` of `tc_signer`, and `SignerInit` for the
private key, the public key, and either with a context through
`ParamsWithContextRef` or `ParamsWithContextOwned`. The generator implements
`KeyPairGenerator` of `tc_asym_cipher`.

## Features

None; the crate always uses `alloc`.

## Usage

```rust
let mut generator = MlDsaKeyPairGenerator::new(&mut rng);
generator.init(&MlDsaKeyGenerationParams::new(MlDsaParameters::ML_DSA_65))?;
let (public_key, private_key) = generator.generate_key_pair()?;
let mut signer = MlDsaSigner::new(MlDsaParameters::ML_DSA_65, &mut rng);
signer.init(&private_key)?;
signer.update(b"hello")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
```

## Security

Signing is variable time, as FIPS 204 and its reference implementation are:
the number of rejection-sampling rounds depends on the secret, and each round
reveals which check rejected it. The rustdoc of `MlDsaSigner` lists what the
timing reveals. Verification is variable time, for public values.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
