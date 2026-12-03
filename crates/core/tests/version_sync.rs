//! Guards the "one version everywhere" rule: Cargo.toml is the source of truth, and the browser
//! extension manifest and the CHANGELOG must agree with it (the installer build depends on this).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

#[test]
fn extension_manifest_version_matches_crate_version() {
    let text = std::fs::read_to_string(root().join("extension").join("manifest.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let crate_version = env!("CARGO_PKG_VERSION");
    // Chrome manifests cannot carry a pre-release suffix.
    let expected = crate_version.split(['-', '+']).next().unwrap();
    assert_eq!(v["version"].as_str().unwrap(), expected, "run scripts/bump-version.ps1 {crate_version}");
}

#[test]
fn changelog_has_an_entry_for_this_version() {
    let log = std::fs::read_to_string(root().join("CHANGELOG.md")).unwrap();
    let want = format!("## [{}]", env!("CARGO_PKG_VERSION"));
    assert!(log.lines().any(|l| l.starts_with(&want)), "CHANGELOG.md needs a '{want}' section");
}

#[test]
fn installer_script_has_a_stable_app_id_and_no_hardcoded_version() {
    let iss = std::fs::read_to_string(root().join("installer").join("magellan.iss")).unwrap();
    assert!(iss.contains("#define AppGuid \"5879769E-A089-4F78-B116-2986F2A009E0\""), "the AppId must never change: it is how upgrades find the existing install");
    assert!(iss.contains("AppVersion={#AppVersion}"));
    assert!(!iss.contains("AppVersion=0."), "the version must come from Cargo.toml");
}
