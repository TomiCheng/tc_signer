# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Rules

- Comments and documentation are written in English only — doc comments,
  README, changelog, and inline comments alike.
- Never wire a README into rustdoc (`#![doc = include_str!("../README.md")]`).
  The README's badges and relative links do not survive rustdoc rendering.
  Crate documentation lives in `//!` and `///` comments; the README repeats what
  a reader on crates.io needs.
- No breaking changes. Public API work is additive: adding items, trait
  implementations, or default methods. If a change cannot be made additively,
  stop and raise it rather than altering an existing signature or behavior.
  The `Signer`, `SignerInit` and `SignerWithRecovery` signatures in particular
  are shared by every signature crate built on `tc_signer`.
- Every crate README opens with the badge block: crates.io, docs.rs, CI,
  license, and rustc.
- Crate READMEs are short and written for crates.io: the badge block, a
  sentence or two on what the crate is, the "Types", "Traits" and "Features"
  lists, a usage example of ten lines or fewer, a short security note and the
  license. Behaviour belongs in the rustdoc, and validation and release
  commands in the root README.
- Crate READMEs use no Markdown tables; crates.io renders them badly. Traits,
  types and features are flat one-line bullets (`` `Item` — what it does. ``),
  with any further detail in the paragraph below the list.

The crate list and workspace-wide checks live in the root
[README.md](README.md); read it rather than restating it here. No crate
contains `unsafe` code, which each crate root forbids. Every crate but
`tc_rsa_signer` is `no_std`: `tc_signer` needs no allocator; `tc_dsa`,
`tc_dsa_signer`, `tc_ec_signer`, `tc_gost3410`, `tc_dstu4145`, `tc_ml_dsa` and
`tc_slh_dsa` always use `alloc`. `tc_rsa_signer` needs `std`, which is a
choice, not a rule of the workspace: its `DigestInfo` goes through
`tc_asn1`'s `std::io` encoding, and a `std` feature can still be added, on by
default, without a breaking change. CI checks `aarch64-unknown-none` without
it.

`tc_signer` holds the contracts alone: `Signer` and `SignerInit<P>`, after
Bouncy Castle's `ISigner`, and `SignerWithRecovery`, after
`ISignerWithRecovery`. Initialization and signing are separate traits, and a
signer implements `SignerInit` once for each key type it accepts, a private key
to sign and a public key to verify. A signer hashes and encodes the message
itself, so `update` takes the message, not a digest; a signature algorithm
that works on a digest, such as the DSA family, sits under a signer that adds
the digest and the encoding. The signature goes into a caller-provided buffer,
so the crate needs no allocator. A signature that does not verify is
`Ok(false)`, not an error. The traits make no timing promise; each signer
documents its own. The crate has no dependencies and no features.

`tc_dsa` holds the DSA family's contracts after Bouncy Castle's `IDsa` and the
parts its algorithms share. `Dsa` signs a hash as (r, s) and verifies such a
pair, `DsaInit<P>` keys it, `DsaKCalculator` gives the secret k, and
`DsaEncoding` writes (r, s) as bytes. `DsaDigestSigner` and
`Gost3410DigestSigner` put a `Dsa` under `Signer`: they hash the message, sign
the hash and encode the signature, as DER or plain, or as GOST's s ‖ r.
`RandomDsaKCalculator` draws k at random and `HMacDsaKCalculator` follows RFC
6979, rekeying before every draw after the first as 3.2 h.3 asks, where Bouncy
Castle rekeys only after a k out of range. The encodings take DER strictly and
bound an encoding by the order's maximum size before parsing it. Every
algorithm, ECDSA and DSA among them, depends on this crate, so none of them can
be a dependency of its tests: the examples and the signing tests live in the
algorithm crates, and its own tests cover the encodings and the k calculators.
`tests/documentation.rs` requires the digest signers' and the encodings'
declarations to say "constant time" or "variable time", exactly one; the
traits make no timing promise, and each k calculator states its own.

`tc_dsa_signer` holds the DSA of FIPS 186 whole, after Bouncy Castle's DSA
classes: `DsaParameters` and its validation data, the keys, `DsaGroupGenerator`,
Bouncy Castle's `DsaParametersGenerator` under the name of `tc_dh_key`'s
`DhGroupGenerator`, `DsaKeyPairGenerator`, and `DsaSigner`, which implements
`Dsa` and `DsaInit` for both keys. The keys live with the signer rather than in
a crate of their own because no other algorithm uses them; a key crate stands
apart only when several algorithms share it, as `tc_dh_key` does. Parameters
and keys are containers, checked by `validate`, which the generators' and the
signer's `init` call. Beyond Bouncy Castle, the signer draws another k when r
or s is zero, and `DsaPrivateKey::validate` checks the range of x. Its
`tests/documentation.rs` reads every source file that declares a function and
requires each declaration it lists to state its timing.

`tc_ec_signer` holds the elliptic-curve signatures that sign a hash with `Dsa`:
`EcdsaSigner`, `EcGost3410Signer` and `EcnrSigner`, one module each, after
Bouncy Castle's `ECDsaSigner`, `ECGost3410Signer` and `ECNRSigner`. They share
the keys of `tc_ec_key` and take a `BaseMultiplier` of `tc_ec_core`, built once
per `init`. GOST and ECNR take k from a `DsaKCalculator`, as ECDSA does, rather
than Bouncy Castle's own draws. DSTU 4145 stays a crate of its own. Its
`tests/documentation.rs` scans each module's signer and error.

`tc_gost3410` holds GOST R 34.10-94 whole, as `tc_dsa_signer` holds DSA:
`Gost3410Parameters` and its validation data, the keys, `Gost3410GroupGenerator`
after Bouncy Castle's `Gost3410ParametersGenerator`, `Gost3410KeyPairGenerator`,
the CryptoPro sets in `named_domains`, and `Gost3410Signer`, which implements
`Dsa` and `DsaInit` for both keys. The generators read the random source as
Bouncy Castle does, so its `Gost3410Test` vectors reproduce; the seven slow
1024-bit cases are `#[ignore]` and pass with `cargo test --release -- --ignored`.

`tc_dstu4145` holds `Dstu4145Signer` and `Dstu4145KeyPairGenerator`, whose
public key is Q = −d·G, over the keys of `tc_ec_key`. `Dstu4145Curve` adds what
`tc_ec_core` lacks, the degree m and field elements from bytes; its
implementation for `&F2mCtCurve` probes them through `create_point`, because
`tc_f2m_curve` exposes neither, and should move to such APIs once
`tc_f2m_curve` has them.

`tc_ml_dsa` and `tc_slh_dsa` hold the post-quantum signatures of FIPS 204 and
FIPS 205 after Bouncy Castle's `MLDsaSigner`, `HashMLDsaSigner`, `SlhDsaSigner`
and `HashSlhDsaSigner`. They implement `Signer` directly, not `Dsa`, and take
`tc_signer`'s `ParamsWithContextRef` and `ParamsWithContextOwned` at `init` for
the context, as Bouncy Castle's `ParametersWithContext`; a bare key keeps the
current context. Keys are containers of their encodings, checked by `validate`,
which the signers' `init` calls. Their `tests/documentation.rs` requires every
function in every source file to state its timing, private helpers included.
ML-DSA signing is variable time as FIPS 204 is, and its rustdoc lists what the
rejection rounds reveal. Bouncy Castle's HashML-DSA and HashSLH-DSA vectors and
OpenSSL 3.5's live in `tests/data`; SLH-DSA's slow OpenSSL case is `#[ignore]`.

`tc_rsa_signer` holds the RSA signatures after Bouncy Castle, each implementing
`Signer` over an RSA engine of `tc_rsa` or any `AsymmetricBlockCipher`:
`RsaDigestSigner` (PKCS#1 v1.5, with `without_digest_info` for Bouncy Castle's
null algorithm), `PssSigner` with `Mgf1` or `XofMgf` as its mask, `X931Signer`,
`Iso9796d2Signer` and `Iso9796d2PssSigner`, which also implement
`SignerWithRecovery`, and `GenericSigner`, Bouncy Castle's NONEwithRSA.
A signature the engine turns down is `Ok(false)` where Bouncy Castle throws,
and a failed verification leaves nothing of its message for the next one.
`Iso9796d2PssSigner` compares the M1 given with the one recovered, which
Bouncy Castle skips. Its `tests/documentation.rs` requires every public
function, and the methods and helpers it lists, to state its timing.

Rust 1.85 is guaranteed for every build in the workspace, tests included.
Besides `tc_*` crates, `tc_dsa` depends on `rand_core` and, through
`tc_bigint`, `num-traits`, and its tests on `rand`; all build on 1.85.
`.cargo/config.toml` sets `incompatible-rust-versions = "allow"` so
`Cargo.lock` tracks the latest releases. Adding any third-party dependency or
dev-dependency hands part of the 1.85 guarantee to that crate; raise it before
doing so.

A crate depends on a workspace sibling through `path` plus `version`, so the
workspace builds and tests against the local crate while the published package
requires the release. When a change needs a sibling API that is not released
yet, raise the `version` requirement to the release that adds it; that release
has to be published first.

## Conventions

Each crate ships its own `README.md`, `CHANGELOG.md`, `LICENSE-MIT`,
`LICENSE-APACHE`, and an explicit `include` list in `Cargo.toml`. Changelog
entries are written as `## <version> - Unreleased` and dated in a separate
commit at release, with `### Added` and `### Compatibility` sections.

Adding a crate to the workspace means five edits beyond the crate itself: the
`members` list, a `-p <crate>` on the single `cargo package --locked` step in
the CI `quality` job (the only place package archives are verified; packaging
the crates in one invocation checks each against its siblings' local sources
rather than their releases), a `cargo tree` check of its dependency set in the
CI `portable` job, a row in the root `README.md`, and
workspace inheritance for `edition`, `rust-version`, `license`, and
`repository`. A missing `rust-version` also leaves clippy suggesting APIs newer
than 1.85.

Documentation is part of the contract: crates use `#![deny(missing_docs)]`,
doctests carry the executable examples, and CI runs `cargo doc` with
`RUSTDOCFLAGS: -D warnings`, with and without `--all-features`. Doc links to
feature-gated items break the build without that feature, so name them in plain
code spans. An additive public API change belongs in the crate README's
contract lists — "Types", "Traits" and "Features" in each crate's
`README.md` — and in the changelog, not only in the code.

Work happens on `feat/*` branches off `develop`; pull requests target `develop`,
which merges to `main`. Commit messages use an imperative subject and a wrapped
body that explains the reasoning, not a bullet list of the diff.

Note: the root `Cargo.toml` uses CRLF line endings while the rest of the tree
uses LF. Tools that rewrite whole files will flip it and produce a noisy diff.
