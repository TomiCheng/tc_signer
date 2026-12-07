# tc_slh_dsa

[![crates.io](https://img.shields.io/crates/v/tc_slh_dsa.svg)](https://crates.io/crates/tc_slh_dsa)
[![docs.rs](https://docs.rs/tc_slh_dsa/badge.svg)](https://docs.rs/tc_slh_dsa)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

SLH-DSA of FIPS 205 and HashSLH-DSA, after Bouncy Castle's `SlhDsaSigner` and
`HashSlhDsaSigner`, implementing the contracts of
[`tc_signer`](https://crates.io/crates/tc_signer). All twelve SHA2 and SHAKE
parameter sets; a pure software implementation. `no_std` with `alloc`, no
`unsafe`, Rust 1.85 or later.

## Types

- `SlhDsaParameters` — the twelve parameter sets, SLH-DSA-SHA2-128s to SLH-DSA-SHAKE-256f.
- `SlhDsaPublicKey`, `SlhDsaPrivateKey` — the key encodings, checked by `validate`; the private key wipes itself on drop.
- `SlhDsaKeyGenerationParams`, `SlhDsaKeyPairGenerator` — key pair generation from three seeds.
- `SlhDsaSigner` — pure SLH-DSA.
- `HashSlhDsaSigner` — HashSLH-DSA, with the pre-hash Bouncy Castle pairs with each set.
- `Deterministic` — deterministic signing, which takes PK.seed as opt_rand.
- `SlhDsaError` — what the keys and signers turn down.

## Traits

Both signers implement `Signer` of `tc_signer`, and `SignerInit` for the
private key, the public key, and either with a context through
`ParamsWithContextRef` or `ParamsWithContextOwned`. The generator implements
`KeyPairGenerator` of `tc_asym_cipher`.

## Features

None; the crate always uses `alloc`.

## Usage

```rust
let mut generator = SlhDsaKeyPairGenerator::new(&mut rng);
generator.init(&SlhDsaKeyGenerationParams::new(SlhDsaParameters::SHAKE_128F))?;
let (public_key, private_key) = generator.generate_key_pair()?;
let mut signer = SlhDsaSigner::new(SlhDsaParameters::SHAKE_128F, &mut rng);
signer.init(&private_key)?;
signer.update(b"hello")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
```

## Security

Signing is constant time in SK.seed and SK.prf: it only hashes, and the
public message digest decides the tree nodes it visits. Verification is
variable time, for public values. The message is kept in memory until the
signature, as SLH-DSA reads it twice.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
