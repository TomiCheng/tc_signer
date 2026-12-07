//! SLH-DSA against vectors from OpenSSL 3.5. The public key and the deterministic signature
//! computed from the same seeds must match byte for byte, and the signature must verify; one
//! vector for each of the twelve parameter sets, and one more without a context for each f set.

use tc_digest::Digest;
use tc_sha::Sha256Digest;
use tc_signer::{ParamsWithContextOwned, ParamsWithContextRef, Signer, SignerInit};
use tc_slh_dsa::{SlhDsaParameters, SlhDsaPrivateKey, SlhDsaSigner};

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

fn params(name: &str) -> SlhDsaParameters {
    SlhDsaParameters::ALL
        .into_iter()
        .find(|params| params.name() == name)
        .unwrap()
}

fn check(small: bool) -> usize {
    let data = include_str!("data/openssl.txt");
    let mut count = 0;
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        if line.split(' ').next().unwrap().ends_with('s') != small {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        let params = params(fields[0]);
        let n = params.n();
        let seeds = bytes(fields[1]);
        let (context, message) = (bytes(fields[2]), bytes(fields[3]));

        let private_key =
            SlhDsaPrivateKey::from_seeds(params, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..])
                .unwrap();
        let public_key = private_key.public_key().unwrap();
        assert_eq!(
            sha256(public_key.encoding()),
            bytes(fields[4]),
            "pk {}",
            fields[0]
        );

        let mut signer = SlhDsaSigner::deterministic(params);
        signer
            .init(&ParamsWithContextRef::new(&private_key, &context))
            .unwrap();
        signer.update(&message).unwrap();
        let mut signature = vec![0; signer.max_signature_size()];
        assert_eq!(
            signer.generate_signature(&mut signature),
            Ok(signature.len())
        );
        assert_eq!(sha256(&signature), bytes(fields[5]), "sig {}", fields[0]);

        let mut verifier = SlhDsaSigner::deterministic(params);
        let params_with_context = ParamsWithContextOwned::new(public_key.clone(), context.clone());
        verifier.init(&params_with_context).unwrap();
        verifier.update(&message).unwrap();
        assert_eq!(
            verifier.verify_signature(&signature),
            Ok(true),
            "{}",
            fields[0]
        );
        count += 1;
    }
    count
}

#[test]
fn the_fast_sets_match_openssl() {
    assert_eq!(check(false), 12);
}

#[test]
#[ignore = "slow in a debug build; run with --release --ignored"]
fn the_small_sets_match_openssl() {
    assert_eq!(check(true), 6);
}
