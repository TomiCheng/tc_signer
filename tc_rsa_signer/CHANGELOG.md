# Changelog

All notable changes to `tc_rsa_signer` are documented in this file.

## 0.1.0 - 2026-12-09

Initial release.

### Added

- `RsaDigestSigner`, after Bouncy Castle's `RsaDigestSigner`: PKCS#1 v1.5
  signatures over a DER `DigestInfo` naming the digest, or, with
  `without_digest_info`, over a `DigestInfo` the caller built, as Bouncy
  Castle's signer with a null algorithm.
- `PssSigner`, after Bouncy Castle's `PssSigner`: RSASSA-PSS with a random or
  fixed salt, MGF1 over any digest or an XOF as the mask through `Mgf1`,
  `XofMgf` and the `MaskGenerator` trait, and `raw` for a prehash, after
  `CreateRawSigner`.
- `X931Signer`, after Bouncy Castle's `X931Signer`, with a trailer naming the
  digest or the implicit one.
- `Iso9796d2Signer` and `Iso9796d2PssSigner`, after Bouncy Castle's
  `Iso9796d2Signer` and `Iso9796d2PssSigner`: ISO/IEC 9796-2 schemes 1, 2 and
  3, implementing `SignerWithRecovery` of `tc_signer`.
- `GenericSigner`, after Bouncy Castle's `GenericSigner`, with
  `with_exact_verification` for encodings that keep their whole input.
- `iso_trailers`, after Bouncy Castle's `IsoTrailers`.
- `RsaDigestSignerError`, `PssSignerError`, `X931SignerError`,
  `Iso9796d2Error` and `GenericSignerError`, `#[non_exhaustive]`.

### Compatibility

- Every signer implements `Signer` and `SignerInit` of `tc_signer`; a private
  key signs and a public key verifies.
- A signature the engine turns down does not verify, where Bouncy Castle
  throws, and a failed verification leaves nothing of its message for the next
  one, where Bouncy Castle's X9.31 and ISO 9796-2 signers can keep it.
- A signing output too short for the signature is an error, not a panic.
- `Iso9796d2PssSigner` compares the front of the message given with the one
  recovered; Bouncy Castle overwrites the one given first, so a changed front
  verifies there.
- The signatures match Bouncy Castle's test vectors for PKCS#1 v1.5, PSS,
  X9.31 and ISO 9796-2.
