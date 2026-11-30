# tc_gost3410

[![crates.io](https://img.shields.io/crates/v/tc_gost3410.svg)](https://crates.io/crates/tc_gost3410)
[![docs.rs](https://docs.rs/tc_gost3410/badge.svg)](https://docs.rs/tc_gost3410)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

GOST R 34.10-94, the signature over a prime field of the Russian standard,
after Bouncy Castle: parameters and keys, the group generator of the
standard's procedures, the CryptoPro parameter sets of RFC 4357, and
`Gost3410Signer`, which implements `Dsa` of
[`tc_dsa`](https://crates.io/crates/tc_dsa). `no_std` with `alloc`, no
`unsafe`, Rust 1.85 or later.

## Types

- `Gost3410Parameters` — p, q and the generator a, with optional validation data.
- `Gost3410ValidationParameters` — the x0 and c that reproduce p and q.
- `Gost3410PublicKey`, `Gost3410PrivateKey` — y and x with their parameters; x is wiped on drop.
- `Gost3410KeyGenerationParams` — the parameters a key pair is generated for.
- `Gost3410GroupGenerator` — procedures A, A', B, B' and C, after Bouncy Castle's `Gost3410ParametersGenerator`.
- `Gost3410KeyPairGenerator` — x and y = a^x mod p.
- `Gost3410Signer` — the signature, after Bouncy Castle's `Gost3410Signer`.
- `named_domains` — CryptoPro-A, CryptoPro-B and CryptoPro-XchA.
- `Gost3410Error`, `Gost3410SignerError` — what the parameters, keys, generators and signer turn down.

## Traits

`Gost3410Signer` implements `Dsa` and `DsaInit` of `tc_dsa` for both keys;
put it under `tc_dsa`'s `Gost3410DigestSigner` with a GOST R 34.11 digest to
sign a whole message. The key pair generator implements `KeyPairGenerator` and
`KeyPairGeneratorInit` of `tc_asym_cipher`, and the keys its
`AsymmetricKeyParams`.

## Features

None; the crate always uses `alloc`.

## Usage

```rust
let mut generator = Gost3410KeyPairGenerator::new(rand::rng());
generator.init(&Gost3410KeyGenerationParams::new(named_domains::cryptopro_a()))?;
let (public_key, private_key) = generator.generate_key_pair()?;
let mut signer = Gost3410DigestSigner::new(Gost3410Signer::new(rand::rng()), Gost3411Digest::new());
signer.init(&private_key)?;
signer.update(b"hello")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
```

## Security

Signing and key generation are constant time in x and k. Verification, the
checks of parameters and public keys, and group generation are variable time,
for public values. Check a public key received from someone else with
`validate` before verifying with it.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
