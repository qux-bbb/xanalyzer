//! Compiles the vendored magic rules for the CLI (same rules as the xa-filetype unit).

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=../xa-filetype/magic/magdir");

    let mut db = pure_magic::MagicDb::new();
    let mut sources = Vec::new();
    for entry in fs::read_dir("../xa-filetype/magic/magdir").expect("magdir") {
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
            continue;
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
