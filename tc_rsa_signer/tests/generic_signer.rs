//! `GenericSigner`, with the key and message of Bouncy Castle's `RsaDigestSignerTest`:
//! NONEwithRSA over a `DigestInfo` built by hand signs as `RsaDigestSigner` does. Also checks
//! that a signature the engine turns down leaves nothing behind, that the key decides the
//! direction, and that the output of a raw RSA engine is padded.

use num_traits::Num;
use tc_asym_encoding::Pkcs1Encoding;
use tc_bigint::PaddedBigUint;
use tc_digest::Digest;
use tc_digest::util::NullDigest;
use tc_rsa::{RsaEngine, RsaKey, RsaKeyOwned, RsaPrivateCrtKeyOwned};
use tc_rsa_signer::{GenericSigner, GenericSignerError};
use tc_sha::Sha256Digest;
use tc_signer::{Signer, SignerInit};

const N: &str = "8012a1ed8f41bd483fb6d3c82f6eb231cfec5be750c569296e3d8ae16daf0fdd329625b0c328214da3ba97e27c3a5d171224b520783fee989a0e568ef1ca4c8aef43b491e335788da3d3bb9e98b34a59f440c0ea06f71cb8ed53ef016f599f58cfb28cac5c3c3b858f012d8c694f1e0d55abe080f4735c31228d9f6fad5baaad";
const E: &str = "11";
const D: &str = "f11403a10da8ebd34ac18ea5feee7c99ffdb07591082a7d584379c02b058965513ed741f8d78b728bbb9965f07f563ef313609a687ffdf3d5e391b676cc817996d7789c01edbcf1f4d30401f79d721c8ec2347c3d87632b73694cb2ad665109e89921e108a1ad7a5930ee1f2995949bd6e2777fa59a2ab8dc5c16f87a1ff3f1";
const P: &str = "9f52b724d55be00bff5b3b441b45c19185060777cdcb41ab3cf028f75ae8b6ed2050f39e6c030aa0252101fd5f5e17ed43cba2408386e01aefa3a70d76f53a21";
const Q: &str = "cdc97c3efd74d2790376de49c4b33ed5b1c7fb522e2d101c5b64ba1b528b3797764bf91526daee5573c04386287996f36f5b4683714e10f2e1db35222856d70d";
const DP: &str = "257cdfcc6e6ff87b4b24866a60c51e7c97c52eef033ee24668b0fa948ddc6746da6d667fa0f1a825ae621e95f8525ffb977b353c5b2ecb51a1cc274e7657d171";
const DQ: &str = "60d749870ddc9f4801a1598c205459cdf94f0cdb610625b2fdd50c4917c90b1a198d29ebd60cac6472b4d47b5e5756183467303ddaf78f815b39fae2e5ce8351";
const QINV: &str = "2edd20ef0aec36c431b83741f2afeb1fc7d215e0573062ed088a9f39e7358fb14422e600fc00a24438179076b45a037b9cb5d28c7a32eb7d300b94e8abcbef52";

const MESSAGE: &[u8] = &[1, 6, 3, 32, 7, 43, 2, 5, 7, 78, 4, 23];

/// As in `rsa_digest_signer.rs`: the SHA-256 signature of MESSAGE, computed apart by RFC 8017
/// §9.2.
const SHA256_SIGNATURE: &str = "3b35bce6174cb3dacfc9eb77c70cffbd68a85699e785f7da1336204193bed8e1af34bfc6e6b24e8e6cfba7c6d6d0618ffe10ee37aee0e6ac50108373529b2631df6220d06c9d7e685d1a7b1623cd6a7eb9fffc9b9438b5def7780fb22d9df8cc872e7885328931be9a5d0fcbe60b619dedaaeaa9329693f5c72318dc77e10579";

/// The SHA-256 `DigestInfo` prefix of RFC 8017 §9.2, note 1.
const SHA256_PREFIX: &str = "3031300d060960864801650304020105000420";

fn int(hex: &str) -> PaddedBigUint {
    PaddedBigUint::from_str_radix(hex, 16).unwrap()
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn public_key() -> RsaKey {
    RsaKeyOwned::new(false, int(N), int(E)).into()
}

fn private_key() -> RsaKey {
    RsaPrivateCrtKeyOwned::new(
        int(N),
        int(E),
        int(D),
        int(P),
        int(Q),
        int(DP),
        int(DQ),
        int(QINV),
    )
    .into()
}

fn digest_info() -> Vec<u8> {
    let mut hash = [0; 32];
    let mut sha256 = Sha256Digest::new();
    sha256.update(MESSAGE);
    sha256.do_final(&mut hash);
    let mut info = bytes(SHA256_PREFIX);
    info.extend_from_slice(&hash);
    info
}

type NoneWithRsa = GenericSigner<Pkcs1Encoding<RsaEngine, rand::rngs::ThreadRng>, NullDigest>;

fn none_with_rsa() -> NoneWithRsa {
    GenericSigner::new(
        Pkcs1Encoding::from_parts(RsaEngine::new(), rand::rng()),
        NullDigest::new(),
    )
}

#[test]
fn none_with_rsa_over_a_digestinfo_signs_as_rsa_digest_signer_does() {
    let mut signer = none_with_rsa();
    signer.init(&private_key()).unwrap();
    signer.update(&digest_info()).unwrap();
    let mut signature = vec![0; signer.max_signature_size()];
    let length = signer.generate_signature(&mut signature).unwrap();
    assert_eq!(signature[..length], bytes(SHA256_SIGNATURE));

    let mut verifier = none_with_rsa();
    verifier.init(&public_key()).unwrap();
    verifier.update(&digest_info()).unwrap();
    assert!(verifier.verify_signature(&signature[..length]).unwrap());
}

#[test]
fn another_message_or_a_damaged_signature_does_not_verify() {
    let signature = bytes(SHA256_SIGNATURE);
    let mut verifier = none_with_rsa();
    verifier.init(&public_key()).unwrap();
    verifier.update(b"another message").unwrap();
    assert!(!verifier.verify_signature(&signature).unwrap());
    let mut damaged = signature.clone();
    damaged[64] ^= 1;
    verifier.update(&digest_info()).unwrap();
    assert!(!verifier.verify_signature(&damaged).unwrap());
}

#[test]
fn a_signature_the_engine_turns_down_leaves_nothing_for_the_next_message() {
    let mut verifier = none_with_rsa();
    verifier.init(&public_key()).unwrap();
    verifier.update(&digest_info()).unwrap();
    assert!(!verifier.verify_signature(&[0xff; 129]).unwrap());
    verifier.update(&digest_info()).unwrap();
    assert!(verifier.verify_signature(&bytes(SHA256_SIGNATURE)).unwrap());
}

#[test]
fn the_key_decides_whether_the_signer_signs_or_verifies() {
    let mut signer = none_with_rsa();
    let mut output = [0; 128];
    assert!(matches!(
        signer.update(b"x"),
        Err(GenericSignerError::NotInitialized)
    ));
    signer.init(&public_key()).unwrap();
    assert!(matches!(
        signer.generate_signature(&mut output),
        Err(GenericSignerError::NotForSigning)
    ));
    signer.init(&private_key()).unwrap();
    assert!(matches!(
        signer.verify_signature(&output),
        Err(GenericSignerError::NotForVerifying)
    ));
}

#[test]
fn a_raw_rsa_engine_signs_the_hash_and_verifies_it() {
    let mut signer = GenericSigner::new(RsaEngine::new(), Sha256Digest::new());
    signer.init(&private_key()).unwrap();
    signer.update(MESSAGE).unwrap();
    let mut signature = vec![0; signer.max_signature_size()];
    let length = signer.generate_signature(&mut signature).unwrap();

    let mut verifier = GenericSigner::new(RsaEngine::new(), Sha256Digest::new());
    verifier.init(&public_key()).unwrap();
    verifier.update(MESSAGE).unwrap();
    assert!(verifier.verify_signature(&signature[..length]).unwrap());
}
