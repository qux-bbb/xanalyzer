//! Compiles the vendored magic rules into a database embedded in the library.
//!
//! `magic/magdir` is the file(1) rule set (see `magic/COPYING`). Compiling it here keeps
//! startup fast and means the binary needs no `magic.mgc` next to it.

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg=-Wl,-undefined,dynamic_lookup");
    }

    println!("cargo:rerun-if-changed=magic/magdir");

    let mut db = pure_magic::MagicDb::new();
    let mut sources = Vec::new();
    for entry in fs::read_dir("magic/magdir").expect("magic/magdir") {
        let path = entry.expect("entry").path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        if name.contains('.') {
            continue; // README.md and friends
        }
        if let Ok(source) = pure_magic::MagicSource::open(&path) {
            sources.push(source);
        }
    }
    db.load_bulk(sources.into_iter());

    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("magic.bin");
    let mut file = fs::File::create(out).expect("create magic.bin");
    db.serialize(&mut file).expect("serialize magic db");
}
