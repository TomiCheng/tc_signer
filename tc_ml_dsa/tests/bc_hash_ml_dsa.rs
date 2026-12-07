//! HashML-DSA against Bouncy Castle's test data, `mldsaNNsha512.rsp` of bc-test-data. For each
//! seed, the public and private key encodings and the deterministic signature must match byte for
//! byte and the signature must verify; ten vectors for each parameter set, half with an empty
//! context and half with a 65-byte one.

use tc_digest::Digest;
use tc_ml_dsa::{HashMlDsaSigner, MlDsaParameters, MlDsaPrivateKey};
use tc_sha::Sha256Digest;
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, Signer, SignerInit};

fn bytes(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    let mut digest = Sha256Digest::new();
    digest.update(data);
    let mut hash = vec![0; 32];
    digest.do_final(&mut hash);
    hash
}

fn params(set: &str) -> MlDsaParameters {
    match set {
        "44" => MlDsaParameters::ML_DSA_44,
        "65" => MlDsaParameters::ML_DSA_65,
        _ => MlDsaParameters::ML_DSA_87,
    }
}

#[test]
fn keys_and_deterministic_hash_ml_dsa_signatures_match_bouncy_castle() {
    let data = include_str!("data/bc_hash_ml_dsa.txt");
    let mut count = 0;
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        let label = format!("{} #{}", fields[0], fields[1]);
        let params = params(fields[0]);
        let seed: [u8; 32] = bytes(fields[2]).try_into().unwrap();
        let (context, message) = (bytes(fields[3]), bytes(fields[4]));

        let private_key = MlDsaPrivateKey::from_seed(params, seed);
        let public_key = private_key.public_key().unwrap();
        assert_eq!(
            sha256(public_key.encoding()),
            bytes(fields[5]),
            "pk {label}"
        );
        assert_eq!(
            sha256(private_key.encoding()),
            bytes(fields[6]),
            "sk {label}"
        );

        let mut signer = HashMlDsaSigner::deterministic(params);
        signer
            .init(&ParamsWithContextRef::new(&private_key, &context))
            .unwrap();
        signer.update(&message).unwrap();
        let mut signature = vec![0; signer.max_signature_size()];
        assert_eq!(
            signer.generate_signature(&mut signature),
            Ok(signature.len())
        );
        assert_eq!(sha256(&signature), bytes(fields[7]), "sig {label}");

        let mut verifier = HashMlDsaSigner::deterministic(params);
        verifier
            .init(&ParamsWithContextOwned::new(public_key, context))
            .unwrap();
        verifier.update(&message).unwrap();
        assert_eq!(verifier.verify_signature(&signature), Ok(true), "{label}");
        count += 1;
    }
    assert_eq!(count, 30);
}
