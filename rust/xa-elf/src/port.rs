//! The Rust port of `xanalyzer/elf_info.py`.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use goblin::elf::Elf;
use regex::bytes::Regex;

fn upx_version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$Id: (UPX .+?) Copyright").expect("valid pattern"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}

pub fn elf_size(content: Vec<u8>) -> Result<i64, String> {
    let elf =
        Elf::parse(&content).map_err(|e| format!("elftools.common.exceptions.ELFError: {e}"))?;
    let header = elf.header;
    Ok(header.e_shoff as i64 + header.e_shentsize as i64 * header.e_shnum as i64)
}

pub fn elf_packer(content: Vec<u8>) -> Result<Option<Vec<String>>, String> {
    if contains(&content, b"E: neither argv[0] nor $_ works.") {
        return Ok(Some(vec![
            "Shc, Shell script compiler, https://github.com/neurobin/shc".to_string(),
        ]));
    }

    if contains(
        &content,
        b"$Info: This file is packed with the UPX executable packer",
    ) {
        let re = upx_version_re();
        return Ok(Some(match re.captures(&content) {
            Some(caps) => vec![
                String::from_utf8(caps[1].to_vec())
                    .map_err(|_| "UnicodeDecodeError: invalid UPX version".to_string())?,
            ],
            None => vec!["UPX unknown version".to_string()],
        }));
    }

    Ok(None)
}
