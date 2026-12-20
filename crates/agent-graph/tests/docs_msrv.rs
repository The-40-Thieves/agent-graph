//! The README's from-source minimum must match the workspace's declared `rust-version`.

#[test]
fn readme_states_the_declared_minimum_rust_version() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let msrv = cargo
        .lines()
        .find_map(|l| l.trim().strip_prefix("rust-version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("workspace Cargo.toml declares rust-version");
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(
        readme.contains(&format!("Requires Rust `{msrv}+`")),
        "README.md must state the from-source minimum as Rust `{msrv}+`"
    );
}
