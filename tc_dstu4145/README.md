# tc_dstu4145

[![crates.io](https://img.shields.io/crates/v/tc_dstu4145.svg)](https://crates.io/crates/tc_dstu4145)
[![docs.rs](https://docs.rs/tc_dstu4145/badge.svg)](https://docs.rs/tc_dstu4145)
[![CI](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_signer/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

The Ukrainian DSTU 4145-2002 signature over elliptic curves on GF(2^m), after
Bouncy Castle's `Dstu4145Signer` and `Dstu4145KeyPairGenerator`. The signer
implements `Dsa` of [`tc_dsa`](https://crates.io/crates/tc_dsa) over the keys
of [`tc_ec_key`](https://crates.io/crates/tc_ec_key). `no_std` with `alloc`,
no `unsafe`, Rust 1.85 or later.

## Types

- `Dstu4145Signer` — the signature, with the secret e of each signature from a `DsaKCalculator`.
- `Dstu4145KeyPairGenerator` — a key pair whose public key is Q = −d·G.
- `Dstu4145Error` — what the signer turns down.

## Traits

- `Dstu4145Curve` — a curve that reports the degree m of its field and makes field elements from bytes; implemented for `&F2mCtCurve` of `tc_f2m_curve`.

The signer implements `Dsa` and `DsaInit` of `tc_dsa` for both keys; put it
under `tc_dsa`'s `DsaDigestSigner` to sign a whole message. The key pair
generator implements `KeyPairGenerator` and `KeyPairGeneratorInit` of
`tc_asym_cipher`.

## Features

None; the crate always uses `alloc`.

## Usage

```rust
let mut generator = Dstu4145KeyPairGenerator::<&F2mCtCurve, _>::new(rand::rng());
generator.init(&EcKeyGenerationParams::new(g))?;
let (public_key, private_key) = generator.generate_key_pair()?;
let dstu = Dstu4145Signer::new(RandomDsaKCalculator::new(rand::rng()));
let mut signer = DsaDigestSigner::with_encoding(dstu, Sha256Digest::new(), PlainDsaEncoding);
signer.init(&private_key)?;
signer.update(b"hello")?;
let mut signature = vec![0; signer.max_signature_size()];
let length = signer.generate_signature(&mut signature)?;
```

## Security

Signing is constant time in d and e, except for the number of draws, as far
as the field multiplication of `tc_f2m_curve` is: constant time on x86 with
PCLMULQDQ, with a cache-timing side channel elsewhere. Verification is
variable time, for public values.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
