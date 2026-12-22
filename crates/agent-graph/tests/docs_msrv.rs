//! The README's from-source minimum must match the workspace's declared `rust-version`.

/// The `rust-version` value declared in a Cargo manifest, ignoring a trailing comment.
fn declared_rust_version(manifest: &str) -> Option<&str> {
    manifest.lines().find_map(|line| {
        let value = line.split('#').next()?.trim();
        let value = value
            .strip_prefix("rust-version")?
            .trim_start()
            .strip_prefix('=')?
            .trim();
        value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
    })
}

#[test]
fn rust_version_is_read_past_a_trailing_comment() {
    assert_eq!(
        declared_rust_version("rust-version = \"1.89\" # MSRV"),
        Some("1.89")
    );
    assert_eq!(declared_rust_version("rust-version='1.89'"), Some("1.89"));
    assert_eq!(declared_rust_version("# rust-version = \"1.0\""), None);
}

#[test]
fn readme_states_the_declared_minimum_rust_version() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let msrv = declared_rust_version(&cargo)
        .expect("the workspace Cargo.toml declares rust-version as a quoted string");
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(
        readme.contains(&format!("Requires Rust `{msrv}+`")),
        "README.md must state the from-source minimum as Rust `{msrv}+`"
    );
}
