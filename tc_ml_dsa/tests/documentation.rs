//! Every function documents its timing: public functions, the methods a type implements, and
//! every private helper, since in these crates nearly every helper is on a secret path.

fn declares_function(line: &str) -> bool {
    let line = line
        .strip_prefix("pub(crate) ")
        .or_else(|| line.strip_prefix("pub "))
        .unwrap_or(line);
    let line = line.strip_prefix("const ").unwrap_or(line);
    line.starts_with("fn ")
}

fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut attribute_depth = 0_i32;
    let mut count = 0;
    let mut missing = Vec::new();
    for line in source.lines().map(str::trim) {
        if let Some(comment) = line.strip_prefix("///") {
            // Lines join with a space, so that a classification may wrap.
            docs.push_str(comment.trim());
            docs.push(' ');
            continue;
        }
        if line.starts_with("#[") || attribute_depth > 0 {
            attribute_depth += line.chars().filter(|&c| c == '[').count() as i32;
            attribute_depth -= line.chars().filter(|&c| c == ']').count() as i32;
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if declares_function(line) {
            count += 1;
            let docs = docs.to_ascii_lowercase();
            if docs.contains("constant time") == docs.contains("variable time") {
                missing.push(line.to_owned());
            }
        }
        docs.clear();
    }
    (count, missing)
}

#[test]
fn every_function_states_constant_or_variable_time() {
    for (name, source, minimum) in [
        ("engine.rs", include_str!("../src/engine.rs"), 16),
        ("error.rs", include_str!("../src/error.rs"), 1),
        (
            "key_pair_generator.rs",
            include_str!("../src/key_pair_generator.rs"),
            3,
        ),
        ("ntt.rs", include_str!("../src/ntt.rs"), 2),
        (
            "params/key_generation_params.rs",
            include_str!("../src/params/key_generation_params.rs"),
            2,
        ),
        (
            "params/ml_dsa_parameters.rs",
            include_str!("../src/params/ml_dsa_parameters.rs"),
            16,
        ),
        (
            "params/private_key.rs",
            include_str!("../src/params/private_key.rs"),
            12,
        ),
        (
            "params/public_key.rs",
            include_str!("../src/params/public_key.rs"),
            6,
        ),
        ("poly.rs", include_str!("../src/poly.rs"), 33),
        ("reduce.rs", include_str!("../src/reduce.rs"), 3),
        ("rounding.rs", include_str!("../src/rounding.rs"), 4),
        ("signer.rs", include_str!("../src/signer.rs"), 37),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} functions scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
