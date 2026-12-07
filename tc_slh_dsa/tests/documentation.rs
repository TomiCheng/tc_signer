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
        ("adrs.rs", include_str!("../src/adrs.rs"), 13),
        ("engine.rs", include_str!("../src/engine.rs"), 2),
        ("error.rs", include_str!("../src/error.rs"), 1),
        ("hash.rs", include_str!("../src/hash.rs"), 14),
        (
            "key_pair_generator.rs",
            include_str!("../src/key_pair_generator.rs"),
            3,
        ),
        (
            "params/key_generation_params.rs",
            include_str!("../src/params/key_generation_params.rs"),
            2,
        ),
        (
            "params/private_key.rs",
            include_str!("../src/params/private_key.rs"),
            13,
        ),
        (
            "params/public_key.rs",
            include_str!("../src/params/public_key.rs"),
            7,
        ),
        (
            "params/slh_dsa_parameters.rs",
            include_str!("../src/params/slh_dsa_parameters.rs"),
            13,
        ),
        ("signer.rs", include_str!("../src/signer.rs"), 42),
        ("tree.rs", include_str!("../src/tree.rs"), 20),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} functions scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
