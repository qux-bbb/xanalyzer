//! The Rust port of `xanalyzer/packer_info.py`.
//!
//! The same three steps as the source: a PEiD signature match at the entry point, then the
//! YARA rules, then the UPX version rewrite; if nothing matched, the PyInstaller marker.
//! The signature database and the compiled rules are cached by their text, like the
//! class-level caches in the original.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

use goblin::pe::PE;
use regex::bytes::Regex;

struct Sig {
    name: String,
    bytes: Vec<Option<u8>>,
}

/// How far past the file size a mapped image may grow. Real images are close to their
/// file size; the slack only covers sections whose virtual size exceeds the raw size.
const MAPPED_IMAGE_SLACK: usize = 16 << 20;

/// `[name]` / `signature = 60 68 ??` / `ep_only = true` blocks, entry-point ones only.
fn parse_db(text: &str) -> Vec<Sig> {
    let mut out: Vec<Sig> = Vec::new();
    let (mut name, mut sig, mut ep_only) = (None, None, false);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let (Some(n), Some(s)) = (name.take(), sig.take())
                && ep_only
            {
                out.push(Sig { name: n, bytes: s });
            }
            name = Some(line[1..line.len() - 1].to_string());
            ep_only = false;
        } else if let Some(value) = line
            .strip_prefix("signature")
            .and_then(|r| r.split('=').nth(1))
        {
            let bytes: Vec<Option<u8>> = value
                .split_whitespace()
                .map(|b| {
                    if b.contains('?') {
                        None
                    } else {
                        u8::from_str_radix(b, 16).ok()
                    }
                })
                .collect();
            if !bytes.is_empty() {
                sig = Some(bytes);
            }
        } else if line.starts_with("ep_only") {
            ep_only = line.ends_with("true");
        }
    }
    if let (Some(n), Some(s)) = (name, sig)
        && ep_only
    {
        out.push(Sig { name: n, bytes: s });
    }
    out
}

/// The allocation size for a mapped image: never larger than the file plus
/// [`MAPPED_IMAGE_SLACK`], and never smaller than the file.
fn image_len(size_of_image: usize, file_len: usize) -> usize {
    size_of_image
        .min(file_len.saturating_add(MAPPED_IMAGE_SLACK))
        .max(file_len)
}

/// `pefile.get_memory_mapped_image()`: headers at 0, every section at its RVA.
fn mapped_image(bytes: &[u8], pe: &PE) -> Vec<u8> {
    let Some(opt) = &pe.header.optional_header else {
        return bytes.to_vec();
    };
    // SizeOfImage is taken straight from the sample, so it must never decide how much
    // memory we allocate: a tiny PE claiming 0xFFFFFFFF would otherwise ask for 4 GiB.
    // Signature matching only reads the bytes around the entry point, which live in a
    // raw section, so a generous multiple of the file size is enough.
    let size = image_len(opt.windows_fields.size_of_image as usize, bytes.len());
    let mut image = vec![0u8; size];
    let headers = (opt.windows_fields.size_of_headers as usize).min(bytes.len());
    image[..headers].copy_from_slice(&bytes[..headers]);
    for s in &pe.sections {
        let start = s.pointer_to_raw_data as usize;
        let end = (start + s.size_of_raw_data as usize).min(bytes.len());
        let va = s.virtual_address as usize;
        if start < end && va + end - start <= image.len() {
            image[va..va + end - start].copy_from_slice(&bytes[start..end]);
        }
    }
    image
}

fn matches_at(sig: &[Option<u8>], data: &[u8]) -> bool {
    data.len() >= sig.len() && sig.iter().zip(data).all(|(w, h)| w.is_none_or(|b| b == *h))
}

fn hash_of(text: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// One cached value per distinct input text.
fn cached<T: 'static>(
    slot: &'static OnceLock<Mutex<HashMap<u64, Arc<T>>>>,
    text: &str,
    make: impl FnOnce() -> T,
) -> Arc<T> {
    let cache = slot.get_or_init(|| Mutex::new(HashMap::new()));
    let key = hash_of(text);
    let mut guard = cache.lock().expect("cache lock");
    if let Some(value) = guard.get(&key) {
        return Arc::clone(value);
    }
    let value = Arc::new(make());
    guard.insert(key, Arc::clone(&value));
    value
}

fn compiled_rules(source: &str) -> Result<Arc<yara_x::Rules>, String> {
    static CACHE: OnceLock<Mutex<HashMap<u64, Arc<yara_x::Rules>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = hash_of(source);
    if let Some(rules) = cache.lock().expect("cache lock").get(&key) {
        return Ok(Arc::clone(rules));
    }
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(source)
        .map_err(|e| format!("yara.SyntaxError: {e}"))?;
    let rules = Arc::new(compiler.build());
    cache
        .lock()
        .expect("cache lock")
        .insert(key, Arc::clone(&rules));
    Ok(rules)
}

fn patterns() -> &'static (Regex, Regex) {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        (
            Regex::new(r"(\d+\.\d+)\x00UPX!").expect("valid pattern"),
            Regex::new(r"(python[0-9.]{2,4})\.dll").expect("valid pattern"),
        )
    })
}

fn capture(pattern: &Regex, data: &[u8]) -> Result<Option<String>, String> {
    match pattern.captures(data) {
        Some(caps) => {
            Ok(Some(String::from_utf8(caps[1].to_vec()).map_err(|_| {
                "UnicodeDecodeError: invalid captured text".to_string()
            })?))
        }
        None => Ok(None),
    }
}

pub fn packer_result(
    content: &[u8],
    peid_db_text: &str,
    yara_source: &str,
) -> Result<Option<Vec<String>>, String> {
    let pe = PE::parse(content).map_err(|e| format!("pefile.PEFormatError: {e}"))?;
    let image = mapped_image(content, &pe);
    let ep = pe
        .header
        .optional_header
        .map(|o| o.standard_fields.address_of_entry_point as usize)
        .unwrap_or(0);
    let entry = image.get(ep..).unwrap_or_default();

    static DB: OnceLock<Mutex<HashMap<u64, Arc<Vec<Sig>>>>> = OnceLock::new();
    let db = cached(&DB, peid_db_text, || parse_db(peid_db_text));
    let mut hits: Vec<(usize, String)> = db
        .iter()
        .filter(|s| matches_at(&s.bytes, entry))
        .map(|s| (s.bytes.len(), s.name.clone()))
        .collect();
    // peutils returns the deepest match group; keep the longest signatures.
    let maxlen = hits.iter().map(|h| h.0).max().unwrap_or(0);
    hits.retain(|h| h.0 == maxlen);

    let (upx_re, py_re) = patterns();
    let mut matches: Vec<String> = hits.into_iter().map(|h| h.1).collect();
    if matches.is_empty() {
        let rules = compiled_rules(yara_source)?;
        let mut scanner = yara_x::Scanner::new(&rules);
        let results = scanner
            .scan(content)
            .map_err(|e| format!("yara.Error: {e}"))?;
        matches = results
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
    }

    if !matches.is_empty() {
        if let Some(i) = matches.iter().position(|m| m.starts_with("UPX"))
            && let Some(version) = capture(upx_re, content)?
        {
            matches[i] = format!("UPX {version}");
        }
        return Ok(Some(matches));
    }

    if memchr::memmem::find(content, b"PyInstaller: FormatMessageW failed.").is_some() {
        return Ok(Some(match capture(py_re, content)? {
            Some(version) => vec![format!("PyInstaller, {version}")],
            None => vec!["PyInstaller, unknown python version".to_string()],
        }));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{MAPPED_IMAGE_SLACK, image_len};

    #[test]
    fn image_len_never_trusts_size_of_image() {
        // A 1 KiB file claiming a 4 GiB image must not allocate 4 GiB.
        assert_eq!(image_len(0xFFFF_FFFF, 1024), 1024 + MAPPED_IMAGE_SLACK);
        // A normal image keeps its declared size.
        assert_eq!(image_len(0x3000, 0x1000), 0x3000);
        // The image is never smaller than the file.
        assert_eq!(image_len(0x10, 0x1000), 0x1000);
        // Saturating at the top of the address space.
        assert_eq!(image_len(usize::MAX, usize::MAX), usize::MAX);
    }
}
