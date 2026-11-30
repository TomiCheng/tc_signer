//! Every public function, every method a type implements, and every helper on a secret path
//! documents its timing.

const METHODS: [&str; 23] = [
    "fmt",
    "init",
    "order",
    "generate_signature",
    "verify_signature",
    "init_key",
    "random_bits",
    "little_endian",
    "generate_key_pair",
    "eq",
    "drop",
    "is_private_key",
    "short",
    "long",
    "next",
    "block",
    "short_start",
    "long_start",
    "primes",
    "two_power_is_one",
    "procedure_a",
    "procedure_b",
    "procedure_c",
];

fn checked(line: &str) -> bool {
    if line.starts_with("pub fn ")
        || line.starts_with("pub const fn ")
        || line.starts_with("pub(crate) fn ")
    {
        return true;
    }
    line.strip_prefix("fn ")
        .and_then(|rest| rest.split(['(', '<']).next())
        .is_some_and(|name| METHODS.contains(&name))
}

fn missing_timing_docs(source: &str) -> (usize, Vec<String>) {
    let mut docs = String::new();
    let mut attribute_depth = 0_i32;
    let mut count = 0;
    let mut missing = Vec::new();
    let mut in_tests = false;
    for line in source.lines().map(str::trim) {
        if line == "mod tests {" {
            in_tests = true;
        }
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
        if !in_tests && checked(line) {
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
fn every_public_method_and_helper_states_constant_or_variable_time() {
    for (name, source, minimum) in [
        ("signer.rs", include_str!("../src/signer.rs"), 8),
        ("error.rs", include_str!("../src/error.rs"), 1),
        (
            "gost3410_error.rs",
            include_str!("../src/gost3410_error.rs"),
            1,
        ),
        ("math.rs", include_str!("../src/math.rs"), 4),
        (
            "key_pair_generator.rs",
            include_str!("../src/key_pair_generator.rs"),
            3,
        ),
        (
            "group_generator.rs",
            include_str!("../src/group_generator.rs"),
            14,
        ),
        (
            "params/parameters.rs",
            include_str!("../src/params/parameters.rs"),
            8,
        ),
        (
            "params/validation_parameters.rs",
            include_str!("../src/params/validation_parameters.rs"),
            6,
        ),
        (
            "params/public_key.rs",
            include_str!("../src/params/public_key.rs"),
            5,
        ),
        (
            "params/private_key.rs",
            include_str!("../src/params/private_key.rs"),
            6,
        ),
        (
            "named_domains.rs",
            include_str!("../src/named_domains.rs"),
            3,
        ),
        (
            "params/key_generation_params.rs",
            include_str!("../src/params/key_generation_params.rs"),
            3,
        ),
    ] {
        let (count, missing) = missing_timing_docs(source);
        assert!(count >= minimum, "only {count} methods scanned in {name}");
        assert!(
            missing.is_empty(),
            "missing timing docs in {name}: {missing:?}"
        );
    }
}
