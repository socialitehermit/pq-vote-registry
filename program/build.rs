//! Generates the Codama IDL (`../idl/codama.json`) from the `#[codama(...)]`
//! annotations in `src/`.

use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let codama = codama::Codama::load(&manifest_dir)
        .and_then(|codama| codama.get_idl())
        .and_then(|idl| codama::NodeTrait::to_json_pretty(&idl))
        .unwrap_or_else(|e| panic!("failed to generate Codama IDL: {e}"));

    let dir = Path::new(&manifest_dir).join("../idl");
    fs::create_dir_all(&dir).unwrap();
    write_if_changed(&dir.join("codama.json"), codama);
}

/// Only write on change so the file's mtime doesn't churn.
fn write_if_changed(path: &Path, mut contents: String) {
    contents.push('\n');
    if fs::read_to_string(path).ok().as_deref() != Some(contents.as_str()) {
        fs::write(path, contents).unwrap();
    }
}
