//! xanalyzer, rewritten in Rust.
//!
//! Mirrors `python -m xanalyzer.main`: same arguments, same log lines, same order of
//! work. The pieces come from the ported unit crates; the description text is the rule
//! engine's own wording (see the migration notes).

use std::borrow::Cow;
use std::fs;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use jiff::Zoned;
use serde_json::Value;

#[path = "../../xa-cert/src/port.rs"]
mod cert;
mod cert_verify;
#[path = "../../xa-elf/src/port.rs"]
mod elf;
#[path = "../../xa-filetype/src/port.rs"]
mod filetype;
#[path = "../../xa-jpg/src/port.rs"]
mod jpg;
#[path = "../../xa-packer/src/port.rs"]
mod packer;
#[path = "../../xa-pe/src/port.rs"]
mod pe;
#[path = "../../xa-strs/src/pynum.rs"]
#[allow(dead_code)]
mod pynum;
#[path = "../../xa-strs/src/port.rs"]
mod strs;
#[path = "../../xa-url/src/port.rs"]
mod urlscan;

use pynum::Num;

const VERSION: &str = include_str!("../../../xanalyzer/VERSION");
const TOOLS_INFO: &str = include_str!("../../../xanalyzer/data/tools_info.json");

fn stamp() -> String {
    Zoned::now().strftime("%Y-%m-%d %H:%M:%S").to_string()
}

struct SaveCtx {
    analyze_path: PathBuf,
    data_path: PathBuf,
}

const NL: &str = if cfg!(windows) { "\r\n" } else { "\n" };

static SAVE: std::sync::OnceLock<Option<SaveCtx>> = std::sync::OnceLock::new();
static LOG_FILE: std::sync::OnceLock<std::sync::Mutex<Option<fs::File>>> =
    std::sync::OnceLock::new();

fn save_ctx() -> Option<&'static SaveCtx> {
    SAVE.get().and_then(|ctx| ctx.as_ref())
}

fn log(level: &str, message: &str) {
    let line = format!("{} {:<8}: {}", stamp(), level, message);
    eprintln!("{line}");
    if save_ctx().is_some()
        && let Ok(mut guard) = LOG_FILE.get_or_init(Default::default).lock()
        && let Some(file) = guard.as_mut()
    {
        let _ = write!(file, "{line}{NL}");
    }
}

/// Escapes anything that could move the cursor, recolour the terminal or reorder text in
/// a log line. Sample data (PDB paths, version strings, file names) is untrusted.
fn escape_untrusted(text: &str) -> Cow<'_, str> {
    use std::fmt::Write as _;

    if !text.chars().any(is_unsafe_char) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if is_unsafe_char(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// C0/C1 control characters plus the bidirectional formatting characters that can
/// visually reorder a path or URL.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn save_strings(
    path: &Path,
    strs: &[Vec<u8>],
    wide: &[Vec<u8>],
    special: &[Vec<u8>],
    special_wide: &[Vec<u8>],
) {
    let Some(ctx) = save_ctx() else {
        return;
    };
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    let write = |suffix: &str, items: &[Vec<u8>], tail: &[u8], map: fn(&[u8]) -> Vec<u8>| {
        if items.is_empty() {
            return;
        }
        let name = format!("{base}_{suffix}");
        let Ok(file) = fs::File::create(ctx.data_path.join(&name)) else {
            return;
        };
        let mut writer = std::io::BufWriter::new(file);
        let mut ok = true;
        for item in items {
            ok = writer.write_all(&map(item)).is_ok() && writer.write_all(tail).is_ok();
            if !ok {
                break;
            }
        }
        ok = ok && writer.flush().is_ok();
        if ok {
            log("INFO", &format!("{} saved", name));
        }
    };

    write("strings.txt", strs, b"\n", |s| s.to_vec());
    write("wide_strings.txt", wide, b"\n\x00", |s| s.to_vec());
    write("wide_to_normal_strings.txt", wide, b"\n", |s| {
        s.iter().copied().filter(|b| *b != 0).collect()
    });
    write("special_strings.txt", special, b"\n", |s| s.to_vec());
    write("special_wide_strings.txt", special_wide, b"\n\x00", |s| {
        s.to_vec()
    });
}

macro_rules! info {
    ($($arg:tt)*) => { log("INFO", &format!($($arg)*)) };
}
macro_rules! warning {
    ($($arg:tt)*) => { log("WARNING", &format!($($arg)*)) };
}

fn py_repr_bytes(bytes: &[u8]) -> String {
    let has_single = bytes.contains(&b'\'');
    let has_double = bytes.contains(&b'"');
    let quote = if has_single && !has_double { '"' } else { '\'' };
    let mut out = String::from("b");
    out.push(quote);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b == quote as u8 => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote);
    out
}

fn py_repr_str(text: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::from("'");
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_char(c) => {
                if (c as u32) < 0x100 {
                    let _ = write!(out, "\\x{:02x}", c as u32);
                } else {
                    let _ = write!(out, "\\u{{{:x}}}", c as u32);
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn py_repr_list_str(items: &[String]) -> String {
    let body: Vec<String> = items.iter().map(|s| py_repr_str(s)).collect();
    format!("[{}]", body.join(", "))
}

fn py_repr_list_bytes(items: &[Vec<u8>]) -> String {
    let body: Vec<String> = items.iter().map(|b| py_repr_bytes(b)).collect();
    format!("[{}]", body.join(", "))
}

fn bytes_of(value: &Value) -> Vec<u8> {
    value
        .get("$bytes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_u64)
                .map(|b| b as u8)
                .collect()
        })
        .unwrap_or_default()
}

fn strings_of(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn exts_of(value: &Value) -> Vec<String> {
    strings_of(value)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn md5_hex(content: &[u8]) -> String {
    use md5::Digest;
    hex_lower(&md5::Md5::digest(content))
}

fn sha256_hex(content: &[u8]) -> String {
    use sha2::Digest;
    hex_lower(&sha2::Sha256::digest(content))
}

/// Resource limits for one run. `None` means "no limit", reachable from the command
/// line by passing `0`.
struct Limits {
    max_file_size: Option<u64>,
    max_files: Option<usize>,
    max_depth: Option<usize>,
    crawl: urlscan::CrawlLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_size: Some(512 * 1024 * 1024),
            max_files: Some(10_000),
            max_depth: Some(32),
            crawl: urlscan::CrawlLimits::default(),
        }
    }
}

/// Collected paths plus what the traversal had to give up on.
struct WalkState {
    paths: Vec<PathBuf>,
    skipped_links: usize,
    truncated: bool,
    depth_capped: bool,
}

/// Symlinks and Windows reparse points (junctions included) can form cycles, so the
/// walk never follows them.
fn is_link_like(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn walk(path: &Path, depth: usize, limits: &Limits, state: &mut WalkState) {
    if state.truncated {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if is_link_like(&meta) {
        state.skipped_links += 1;
        return;
    }
    if meta.is_file() {
        if limits.max_files.is_some_and(|max| state.paths.len() >= max) {
            state.truncated = true;
            return;
        }
        state.paths.push(path.to_path_buf());
        return;
    }
    if !meta.is_dir() {
        // Devices, FIFOs and sockets are not samples.
        return;
    }
    if limits.max_depth.is_some_and(|max| depth >= max) {
        state.depth_capped = true;
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for child in children {
        if state.truncated {
            return;
        }
        walk(&child, depth + 1, limits, state);
    }
}

enum ReadOutcome {
    Content(Vec<u8>),
    NotRegular,
    TooLarge(u64),
}

/// Reads one file under a hard size cap. The metadata comes from the open handle, so a
/// file that grows after the check, or is swapped for something else, still cannot get
/// past the cap.
fn read_limited(path: &Path, limit: Option<u64>) -> std::io::Result<ReadOutcome> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(ReadOutcome::NotRegular);
    }
    let cap = limit.unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Ok(ReadOutcome::TooLarge(meta.len()));
    }
    let hint = usize::try_from(meta.len().min(16 << 20)).unwrap_or(0);
    let mut content = Vec::with_capacity(hint);
    file.take(cap.saturating_add(1)).read_to_end(&mut content)?;
    if content.len() as u64 > cap {
        return Ok(ReadOutcome::TooLarge(content.len() as u64));
    }
    Ok(ReadOutcome::Content(content))
}

fn tool_description(name: &str) -> Option<String> {
    let info: serde_json::Value = serde_json::from_str(TOOLS_INFO).ok()?;
    info.get(name).and_then(Value::as_str).map(str::to_string)
}

fn recommendations(
    file_type: &str,
    versioninfo: &[(String, String)],
    resource_exts: &[String],
    packers: &[String],
    exts: &[String],
) -> Vec<String> {
    let mut names: Vec<&str> = Vec::new();
    if file_type.starts_with("PE") || file_type.starts_with("MS-DOS executable") {
        names.push("XPEViewer");
        if versioninfo
            .iter()
            .any(|(n, v)| n == "Comments" && v == "This installation was built with Inno Setup.")
        {
            names.push("Innounp");
        }
        if file_type.contains("Mono/.Net assembly") {
            names.push("dnSpy");
        }
        if file_type.contains("Nullsoft Installer") {
            names.push("7z-build-nsis");
        }
        let resource_has = [
            ".ico", ".png", ".jpg", ".bmp", ".gif", ".exe", ".dll", ".sys",
        ]
        .iter()
        .any(|ext| resource_exts.iter().any(|e| e == ext));
        if resource_has {
            names.push("Resource Hacker");
        }
    } else if file_type.starts_with("ELF") {
        names.push("XELFViewer");
    } else if file_type.contains("Android package (APK)") {
        names.push("JADX");
    } else if file_type.contains("Name of Creating Application: WPS") {
        names.push("WPS Office");
    } else if file_type == "Microsoft Word 2007+"
        || file_type.contains("Name of Creating Application: Microsoft Office Word")
    {
        names.push("Microsoft Office Word");
    } else if file_type == "Microsoft Excel 2007+"
        || file_type.contains("Name of Creating Application: Microsoft Office Excel")
    {
        names.push("Microsoft Office Excel");
    } else if file_type == "Microsoft PowerPoint 2007+"
        || file_type.contains("Name of Creating Application: Microsoft Office PowerPoint")
    {
        names.push("Microsoft Office PowerPoint");
    } else if file_type.starts_with("pcap capture file")
        || file_type.starts_with("pcapng capture file")
        || file_type.starts_with("tcpdump capture file")
    {
        names.push("Wireshark");
        names.push("BruteShark");
    }

    for packer in packers {
        if packer.starts_with("UPX ") {
            names.push("UPX");
        }
        if packer.starts_with("PyInstaller,") {
            names.push("PyInstaller Extractor");
        }
    }
    if exts.iter().any(|e| e == ".xls") {
        names.push("oletools");
    } else if exts.iter().any(|e| e == ".msi") {
        names.push("lessmsi");
    }

    names
        .into_iter()
        .map(|name| match tool_description(name) {
            Some(desc) => format!("{name}: {desc}"),
            None => format!("{name}: None"),
        })
        .collect()
}

fn describe(content: &[u8]) -> Result<String, String> {
    let mut text = filetype::magic_message(content)?;
    if let Some(name) = filetype::app_name(content) {
        text.push_str(&format!(", Name of Creating Application: {name}"));
    }
    Ok(text)
}

fn analyze_pe(
    content: &[u8],
    exts: &[String],
    file_size: usize,
    path: &Path,
) -> (Vec<(String, String)>, Vec<String>, Vec<String>) {
    let info = match pe::pe_info(content, exts) {
        Ok(info) => info,
        Err(e) => {
            warning!("{}", escape_untrusted(&e));
            return (Vec::new(), Vec::new(), Vec::new());
        }
    };

    let pe_size = info
        .get("pe_size")
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    if let Some(pe_size) = pe_size
        && pe_size != file_size
    {
        warning!(
            "pe weird size: file_size {}(0x{:x}), pe_size {}(0x{:x})",
            file_size,
            file_size,
            pe_size,
            pe_size
        );
        if pe_size < file_size
            && let Some(ctx) = save_ctx()
        {
            let base = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let stripped = format!("{base}_stripped");
            if fs::write(ctx.data_path.join(&stripped), &content[..pe_size]).is_ok() {
                info!("{} saved", stripped);
            }
            let appended = format!("{base}_appended_data");
            if fs::write(ctx.data_path.join(&appended), &content[pe_size..]).is_ok() {
                info!("{} saved", appended);
            }
        }
    }

    if let Some(time) = info.get("compile_time").and_then(Value::as_str) {
        info!("compile time: {}", escape_untrusted(time));
    }
    if let Some(pdb) = info.get("pdb_path").and_then(Value::as_str) {
        info!("pdb path: {}", escape_untrusted(pdb));
    }

    let versioninfo: Vec<(String, String)> = info
        .get("versioninfo")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item.get("name")?.as_str()?.to_string(),
                        item.get("value")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    if !versioninfo.is_empty() {
        info!("versioninfo:");
        for (name, value) in &versioninfo {
            info!(
                "    \"{}\": \"{}\"",
                escape_untrusted(name),
                escape_untrusted(value)
            );
        }
    }

    if let Ok(Value::Array(certs)) = cert::cert_fields(content) {
        let results = cert_verify::verify(content, Some(path));
        if !certs.is_empty() {
            info!("contains certificates:");
        }
        for (index, cert) in certs.iter().enumerate() {
            let field = |key: &str| {
                cert.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            info!("    Subject: {}", escape_untrusted(&field("subject")));
            info!("    Issuer: {}", escape_untrusted(&field("issuer")));
            info!(
                "    Serial number: {}",
                escape_untrusted(&field("serial_number"))
            );
            if cert.get("signing_time").map(Value::is_null).unwrap_or(true) {
                warning!("    Can not get signing time, please view it manually");
            } else {
                info!(
                    "    Signing time: {}",
                    escape_untrusted(&field("signing_time"))
                );
            }
            info!("    Valid from: {}", escape_untrusted(&field("valid_from")));
            info!("    Valid to: {}", escape_untrusted(&field("valid_to")));
            let Some(result) = results.get(index) else {
                continue;
            };
            if result.signature.valid {
                info!("    Signature: valid");
            } else {
                warning!("    Signature: {}", result.signature.text());
            }
            match result.trust.as_ref() {
                Some(trust) => {
                    if trust.status == cert_verify::TrustStatus::Trusted {
                        info!("    Trust: {}", trust.text());
                    } else {
                        warning!("    Trust: {}", trust.text());
                    }
                }
                None => warning!(
                    "    Trust: unknown (not evaluated per signature; the file-level result applies to the primary signature)"
                ),
            }
        }
    }

    if let Some(sections) = info.get("sections").and_then(Value::as_array) {
        let names: Vec<Vec<u8>> = sections.iter().map(bytes_of).collect();
        info!("section names: {}", py_repr_list_bytes(&names));
    }
    if let Some(dll) = info.get("dll_name")
        && !dll.is_null()
    {
        info!("dll name: {}", py_repr_bytes(&bytes_of(dll)));
    }

    let mut packers: Vec<String> = Vec::new();
    if let Ok(Some(list)) = packer::packer_result(content, PEID_DB, YARA_SOURCE) {
        info!("packer: {}", py_repr_list_str(&list));
        packers = list;
    }

    if exts.len() == 1 && exts[0] == ".exe" {
        let imports: Vec<String> = strings_of(info.get("imports").unwrap_or(&Value::Null))
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        match imports.len() {
            0 => warning!("the exe does not have import api"),
            1 => {
                if imports[0].starts_with("kernel32.loadlibrary") {
                    warning!("the exe only has 1 import api: {}", imports[0]);
                }
            }
            2 if imports.iter().any(|i| i == "kernel32.getprocaddress")
                && imports.iter().any(|i| {
                    i != "kernel32.getprocaddress" && i.starts_with("kernel32.loadlibrary")
                }) =>
            {
                warning!(
                    "the exe only has 2 import api: {}",
                    py_repr_list_str(&imports)
                );
            }
            _ => {}
        }
    }

    let resource_exts = resource_exts_for(content).unwrap_or_default();
    let mut weird: Vec<String> = Vec::new();
    for ext in &resource_exts {
        if matches!(ext.as_str(), ".exe" | ".dll" | ".sys") && !weird.contains(ext) {
            weird.push(ext.clone());
        }
    }
    if !weird.is_empty() {
        warning!("pe weird resource type: {}", py_repr_list_str(&weird));
    }
    (versioninfo, resource_exts, packers)
}

/// How deep the resource tree may nest before we stop. Real images use two or three
/// levels; a crafted one could nest until the stack runs out.
const MAX_RESOURCE_DEPTH: usize = 32;
/// How many resource extensions a single PE may contribute to the result.
const MAX_RESOURCE_EXTS: usize = 4096;

fn walk_resources(
    dir: pelite::resources::Directory<'_>,
    type_id: Option<u32>,
    depth: usize,
    out: &mut Vec<String>,
) {
    use pelite::resources::{Entry, Name};

    if depth >= MAX_RESOURCE_DEPTH || out.len() >= MAX_RESOURCE_EXTS {
        return;
    }
    for entry in dir.entries() {
        if out.len() >= MAX_RESOURCE_EXTS {
            return;
        }
        let id = match entry.name() {
            Ok(Name::Id(id)) => Some(id),
            _ => None,
        };
        match entry.entry() {
            Ok(Entry::Directory(child)) => {
                walk_resources(child, type_id.or(id), depth + 1, out);
            }
            Ok(Entry::DataEntry(data)) => {
                let mut exts: Vec<String> = Vec::new();
                if let Ok(bytes) = data.bytes()
                    && let Ok(value) = filetype::guess_ext(bytes)
                {
                    exts = exts_of(&value);
                }
                // RT_ICON / RT_GROUP_ICON：原始图标数据没有文件头
                if exts.is_empty() && matches!(type_id, Some(3) | Some(14)) {
                    exts.push(".ico".to_string());
                }
                out.extend(exts);
            }
            Err(_) => {}
        }
    }
}

fn resource_exts_for(content: &[u8]) -> Option<Vec<String>> {
    use pelite::pe32::{Pe as _, PeFile as Pe32};
    use pelite::pe64::{Pe as _, PeFile as Pe64};

    let mut out = Vec::new();
    if let Ok(file) = Pe64::from_bytes(content)
        && let Ok(resources) = file.resources()
        && let Ok(root) = resources.root()
    {
        walk_resources(root, None, 0, &mut out);
        return Some(out);
    }
    if let Ok(file) = Pe32::from_bytes(content)
        && let Ok(resources) = file.resources()
        && let Ok(root) = resources.root()
    {
        walk_resources(root, None, 0, &mut out);
        return Some(out);
    }
    None
}
fn analyze_elf(content: &[u8], file_size: usize) -> Vec<String> {
    if let Ok(elf_size) = elf::elf_size(content) {
        // 原实现是 `if elf_size and ...`：为 0 时直接跳过
        if elf_size != 0 && elf_size as usize != file_size {
            warning!(
                "elf weird size: file_size {}(0x{:x}), elf_size {}(0x{:x})",
                file_size,
                file_size,
                elf_size,
                elf_size
            );
        }
    }
    match elf::elf_packer(content) {
        Ok(Some(packers)) => {
            info!("packer: {}", py_repr_list_str(&packers));
            packers
        }
        _ => Vec::new(),
    }
}
fn analyze_jpg(content: &[u8]) {
    let Ok(info) = jpg::jpg_tail_info(content) else {
        return;
    };
    if !info
        .get("is_weird")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return;
    }
    if !info
        .get("has_ffd9")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        warning!("jpg weird tail not endswith FFD9 and not contain FFD9");
        return;
    }
    warning!(
        "jpg weird tail not endswith FFD9, possible_jpg_size={}, possible_extra_size={}, extra={}",
        info.get("possible_jpg_size")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        info.get("possible_extra_size")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        info.get("extra")
            .map(bytes_of)
            .map(|b| py_repr_bytes(&b))
            .unwrap_or_default()
    );
}

const PEID_DB: &str = include_str!("../../../xanalyzer/data/UserDB.TXT");
const YARA_SOURCE: &str = include_str!("../../../xanalyzer/data/yara_rules/packers/UPX_PE.yar");

fn analyze_file(path: &Path, minstrlen: i64, limits: &Limits) {
    info!("processing {}", escape_untrusted(&path.to_string_lossy()));
    let content = match read_limited(path, limits.max_file_size) {
        Ok(ReadOutcome::Content(content)) => content,
        Ok(ReadOutcome::TooLarge(size)) => {
            warning!(
                "{}: file is {} bytes, which is over the {} byte limit, skipped",
                escape_untrusted(&path.to_string_lossy()),
                size,
                limits.max_file_size.unwrap_or(0)
            );
            return;
        }
        Ok(ReadOutcome::NotRegular) => {
            warning!(
                "{}: not a regular file, skipped",
                escape_untrusted(&path.to_string_lossy())
            );
            return;
        }
        Err(e) => {
            warning!(
                "{}: {}",
                escape_untrusted(&path.to_string_lossy()),
                escape_untrusted(&e.to_string())
            );
            return;
        }
    };
    let file_size = content.len();

    info!("md5: {}", md5_hex(&content));
    info!("sha256: {}", sha256_hex(&content));

    let file_type = describe(&content).unwrap_or_else(|_| "data".to_string());
    let exts = filetype::guess_ext(&content)
        .map(|v| exts_of(&v))
        .unwrap_or_default();

    info!("file type: {}", escape_untrusted(&file_type));
    info!("possible extension names: {}", py_repr_list_str(&exts));
    info!("file size: {}(0x{:x})", file_size, file_size);
    let size_text =
        strs::windows_style_file_size(Num::Int(file_size as i64)).unwrap_or_else(|_| String::new());
    info!("windows style file size: {}", size_text);

    let strs = strs::find_strs(&content, minstrlen).unwrap_or_default();
    if !strs.is_empty() {
        info!("str num: {}", strs.len());
    }
    let wide = strs::find_wide_strs(&content, minstrlen).unwrap_or_default();
    if !wide.is_empty() {
        info!("wide str num: {}", wide.len());
    }
    let special = strs::find_special_strs(&content).unwrap_or_default();
    if !special.is_empty() {
        info!("special strs num: {}", special.len());
    }
    let special_wide = strs::find_special_wide_strs(&content).unwrap_or_default();
    if !special_wide.is_empty() {
        info!("special wide str num: {}", special_wide.len());
    }
    save_strings(path, &strs, &wide, &special, &special_wide);

    let (versioninfo, resource_exts, packers) =
        if file_type.starts_with("PE") || file_type.starts_with("MS-DOS executable") {
            analyze_pe(&content, &exts, file_size, path)
        } else if file_type.starts_with("ELF") {
            (Vec::new(), Vec::new(), analyze_elf(&content, file_size))
        } else if file_type.starts_with("JPEG image data") {
            analyze_jpg(&content);
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

    let tools = recommendations(&file_type, &versioninfo, &resource_exts, &packers, &exts);
    if !tools.is_empty() {
        info!("recommended tool info:");
        for tool in tools {
            info!("    {}", tool);
        }
    }
    info!("{}", "-".repeat(80));
}

fn analyze_url(url: &str, deep: bool, limits: &Limits) {
    info!("processing {}", escape_untrusted(url));
    match urlscan::url_scan_with(url.to_string(), deep, &limits.crawl) {
        Ok(result) => {
            let kind = result
                .get("hostname_type")
                .and_then(Value::as_str)
                .unwrap_or("other");
            if kind == "domain" {
                let ips = strings_of(result.get("resolved_ip_list").unwrap_or(&Value::Null));
                if ips.is_empty() {
                    warning!("unable to resolve to ip");
                } else {
                    info!("resolved_ip_list: {}", py_repr_list_str(&ips));
                }
            }

            let status = result
                .get("status_code")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if status != 0 {
                info!("url status code: {}", status);
                if let Some(robots) = result.get("robots_info")
                    && !robots.is_null()
                {
                    let data = bytes_of(robots);
                    let word = if data.len() == 1 { "byte" } else { "bytes" };
                    info!("site has robots.txt({} {}):", data.len(), word);
                    if data.len() < 80 {
                        info!("    content: {}", py_repr_bytes(&data));
                    } else {
                        info!("    80 bytes content: {}", py_repr_bytes(&data[..80]));
                    }
                    if let Some(ctx) = save_ctx()
                        && fs::write(ctx.data_path.join("robots.txt"), &data).is_ok()
                    {
                        info!("robots.txt saved");
                    }
                }
            }

            if deep {
                if kind == "domain" {
                    info!("scanning link and subdomain...");
                } else {
                    info!("scanning link...");
                }
                if let Some(events) = result.get("events").and_then(Value::as_array) {
                    for event in events {
                        let Some(pair) = event.as_array() else {
                            continue;
                        };
                        let name = pair.first().and_then(Value::as_str).unwrap_or("");
                        let text = pair.get(1).and_then(Value::as_str).unwrap_or("");
                        if name == "request" {
                            info!("request: {}", escape_untrusted(text));
                        } else {
                            warning!("{}", escape_untrusted(text));
                        }
                    }
                }
                let links = strings_of(result.get("links").unwrap_or(&Value::Null));
                info!("link num: {}", links.len());
                let subs = strings_of(result.get("subdomain_list").unwrap_or(&Value::Null));
                if kind == "domain" && !subs.is_empty() {
                    info!("subdomain_list: {}", py_repr_list_str(&subs));
                }
                if let Some(ctx) = save_ctx() {
                    let mut text = String::new();
                    for link in links.iter().skip(1) {
                        text.push_str(link);
                        text.push_str(NL);
                    }
                    if !text.is_empty() {
                        let _ = fs::write(ctx.data_path.join("url_links.txt"), text);
                    }
                }
            }
        }
        Err(e) => warning!("{}", escape_untrusted(&e)),
    }
    info!("{}", "-".repeat(80));
}
const USAGE: &str = "usage: xanalyzer [-h] (-f FILE [FILE ...] | -u URL | --version) [-s] [--deep]
                 [--minstrlen MINSTRLEN] [--max-file-size BYTES] [--max-files NUM]
                 [--max-depth NUM] [--max-pages NUM] [--crawl-depth NUM]
                 [--max-queue NUM] [--max-total-bytes BYTES]";

fn fail(message: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("xanalyzer: error: {message}");
    std::process::exit(2);
}

fn parse_count(flag: &str, value: &str) -> usize {
    match value.parse() {
        Ok(value) => value,
        Err(_) => fail(&format!("argument {flag}: invalid int value: '{value}'")),
    }
}

/// Bytes, with an optional binary suffix (`K`, `M`, `G`). `0` means "no limit".
fn parse_size(flag: &str, value: &str) -> u64 {
    let (digits, scale) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1 << 10),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1 << 20),
        Some(b'g' | b'G') => (&value[..value.len() - 1], 1 << 30),
        _ => (value, 1),
    };
    match digits.parse::<u64>() {
        Ok(value) => value.saturating_mul(scale),
        Err(_) => fail(&format!("argument {flag}: invalid size value: '{value}'")),
    }
}

fn help() -> ! {
    println!("{USAGE}");
    println!();
    println!("Process some files and urls. 'xa' can be used instead of 'xanalyzer'");
    println!();
    println!("options:");
    println!("  -h, --help            show this help message and exit");
    println!("  -f FILE [FILE ...], --file FILE [FILE ...]");
    println!("                        analyze one or more files, can be a folder path");
    println!("  -u URL, --url URL     analyze the url");
    println!("  --version             print version info");
    println!("  -s, --save            save log and data");
    println!("  --deep                analyze deeply");
    println!("  --minstrlen MINSTRLEN");
    println!(
        "                        minimum length of the string to be extracted, default 4, not less than 2"
    );
    println!("  --max-file-size BYTES");
    println!("                        skip files larger than this, default 512M, 0 means no limit");
    println!("  --max-files NUM       stop after this many files, default 10000, 0 means no limit");
    println!("  --max-depth NUM");
    println!(
        "                        stop descending after this many folder levels, default 32, 0 means no limit"
    );
    println!("  --max-pages NUM");
    println!("                        deep scan: stop after this many pages, default 100");
    println!("  --crawl-depth NUM     deep scan: follow links at most this many hops, default 3");
    println!("  --max-queue NUM");
    println!(
        "                        deep scan: queue at most this many urls, default 1000, 0 means no limit"
    );
    println!("  --max-total-bytes BYTES");
    println!(
        "                        deep scan: stop after downloading this much, default 64M, 0 means no limit"
    );
    std::process::exit(0);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut files: Vec<String> = Vec::new();
    let mut url: Option<String> = None;
    let mut version = false;
    let mut save = false;
    let mut deep = false;
    let mut minstrlen: i64 = 4;
    let mut max_file_size: u64 = 512 * 1024 * 1024;
    let mut max_files: usize = 10_000;
    let mut max_depth: usize = 32;
    let mut max_pages: usize = 100;
    let mut crawl_depth: usize = 3;
    let mut max_queue: usize = 1_000;
    let mut max_total_bytes: u64 = 64 << 20;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => help(),
            "-f" | "--file" => {
                let before = files.len();
                i += 1;
                while i < args.len() && !args[i].starts_with('-') {
                    files.push(args[i].clone());
                    i += 1;
                }
                if files.len() == before {
                    fail("argument -f/--file: expected at least one argument");
                }
                continue;
            }
            "-u" | "--url" => {
                match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => url = Some(value.clone()),
                    _ => fail("argument -u/--url: expected one argument"),
                }
                i += 2;
                continue;
            }
            "--version" => version = true,
            "-s" | "--save" => save = true,
            "--deep" => deep = true,
            "--minstrlen" => {
                let value = match args.get(i + 1) {
                    Some(value) => value,
                    None => fail("argument --minstrlen: expected one argument"),
                };
                minstrlen = match value.parse() {
                    Ok(value) => value,
                    Err(_) => fail(&format!(
                        "argument --minstrlen: invalid int value: '{value}'"
                    )),
                };
                i += 2;
                continue;
            }
            "--max-file-size" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-file-size: expected one argument"),
                };
                max_file_size = parse_size("--max-file-size", value);
                i += 2;
                continue;
            }
            "--max-files" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-files: expected one argument"),
                };
                max_files = parse_count("--max-files", value);
                i += 2;
                continue;
            }
            "--max-depth" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-depth: expected one argument"),
                };
                max_depth = parse_count("--max-depth", value);
                i += 2;
                continue;
            }
            "--max-pages" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-pages: expected one argument"),
                };
                max_pages = parse_count("--max-pages", value);
                i += 2;
                continue;
            }
            "--crawl-depth" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --crawl-depth: expected one argument"),
                };
                crawl_depth = parse_count("--crawl-depth", value);
                i += 2;
                continue;
            }
            "--max-queue" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-queue: expected one argument"),
                };
                max_queue = parse_count("--max-queue", value);
                i += 2;
                continue;
            }
            "--max-total-bytes" => {
                let value = match args.get(i + 1) {
                    Some(value) if !value.starts_with('-') => value,
                    _ => fail("argument --max-total-bytes: expected one argument"),
                };
                max_total_bytes = parse_size("--max-total-bytes", value);
                i += 2;
                continue;
            }
            other if other.starts_with('-') => {
                fail(&format!("unrecognized arguments: {other}"));
            }
            _ => {}
        }
        i += 1;
    }

    let chosen = usize::from(!files.is_empty()) + usize::from(url.is_some()) + usize::from(version);
    if chosen == 0 {
        fail("one of the arguments -f/--file -u/--url --version is required");
    }
    if chosen > 1 {
        fail("argument --version/-u/--url: not allowed with argument -f/--file");
    }

    if version {
        println!("{}", VERSION.trim());
        return;
    }
    if minstrlen < 2 {
        println!("minstrlen must >= 2");
        return;
    }

    if save {
        let analyze_path = PathBuf::from(format!(
            "xanalyzer_{}",
            Zoned::now().strftime("%Y%m%d_%H%M%S")
        ));
        let data_path = analyze_path.join("data");
        let _ = fs::create_dir_all(&data_path);
        let _ = SAVE.set(Some(SaveCtx {
            analyze_path: analyze_path.clone(),
            data_path,
        }));
        if let Ok(file) = fs::File::create(analyze_path.join("xanalyzer.log"))
            && let Ok(mut slot) = LOG_FILE.get_or_init(Default::default).lock()
        {
            *slot = Some(file);
        }
    }

    info!("{}", "=".repeat(80));

    let limits = Limits {
        max_file_size: (max_file_size != 0).then_some(max_file_size),
        max_files: (max_files != 0).then_some(max_files),
        max_depth: (max_depth != 0).then_some(max_depth),
        crawl: urlscan::CrawlLimits {
            max_pages: if max_pages == 0 {
                usize::MAX
            } else {
                max_pages
            },
            max_depth: if crawl_depth == 0 {
                usize::MAX
            } else {
                crawl_depth
            },
            max_queue: if max_queue == 0 {
                usize::MAX
            } else {
                max_queue
            },
            max_total_bytes: if max_total_bytes == 0 {
                u64::MAX
            } else {
                max_total_bytes
            },
        },
    };

    if !files.is_empty() {
        let mut state = WalkState {
            paths: Vec::new(),
            skipped_links: 0,
            truncated: false,
            depth_capped: false,
        };
        for file in &files {
            if !Path::new(file).exists() {
                warning!("{} does not exist!!!", escape_untrusted(file));
                continue;
            }
            walk(Path::new(file), 0, &limits, &mut state);
        }
        if state.truncated {
            warning!(
                "file limit ({}) reached, the rest of the files were skipped",
                max_files
            );
        }
        if state.depth_capped {
            warning!(
                "folder depth limit ({}) reached, deeper folders were skipped",
                max_depth
            );
        }
        if state.skipped_links > 0 {
            warning!(
                "skipped {} symbolic link(s) or junction(s)",
                state.skipped_links
            );
        }
        for path in state.paths {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                analyze_file(&path, minstrlen, &limits);
            }));
            if outcome.is_err() {
                warning!(
                    "{}: analysis panicked, skipped",
                    escape_untrusted(&path.to_string_lossy())
                );
            }
        }
    }

    if let Some(url) = url {
        analyze_url(&url, deep, &limits);
    }

    if let Some(ctx) = save_ctx() {
        info!(
            "the log and data are saved to {} folder",
            ctx.analyze_path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xanalyzer-test-{}-{tag}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn empty_state() -> WalkState {
        WalkState {
            paths: Vec::new(),
            skipped_links: 0,
            truncated: false,
            depth_capped: false,
        }
    }

    #[test]
    fn escape_untrusted_leaves_plain_text_alone() {
        assert_eq!(escape_untrusted("C:\\a\\b.exe"), "C:\\a\\b.exe");
        assert_eq!(escape_untrusted("hello world"), "hello world");
    }

    #[test]
    fn escape_untrusted_escapes_control_and_bidi_characters() {
        assert_eq!(escape_untrusted("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(escape_untrusted("a\rb"), "a\\u{d}b");
        assert_eq!(escape_untrusted("a\u{202e}b"), "a\\u{202e}b");
    }

    #[test]
    fn parse_size_accepts_binary_suffixes() {
        assert_eq!(parse_size("--max-file-size", "0"), 0);
        assert_eq!(parse_size("--max-file-size", "512"), 512);
        assert_eq!(parse_size("--max-file-size", "512M"), 512 << 20);
        assert_eq!(parse_size("--max-file-size", "1G"), 1 << 30);
    }

    #[test]
    fn timestamp_formats_match_previous_chrono_output() {
        let zoned = jiff::Timestamp::from_second(0)
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC);
        assert_eq!(
            zoned.strftime("%Y-%m-%d %H:%M:%S").to_string(),
            "1970-01-01 00:00:00"
        );
        assert_eq!(
            zoned.strftime("%Y%m%d_%H%M%S").to_string(),
            "19700101_000000"
        );
        let s = stamp();
        assert_eq!(s.len(), 19);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[10..11], " ");
        assert_eq!(&s[13..14], ":");
        assert_eq!(&s[16..17], ":");
    }

    #[test]
    fn read_limited_stops_at_the_cap() {
        let dir = temp_dir("read");
        let path = dir.join("sample.bin");
        fs::write(&path, b"0123456789").unwrap();

        match read_limited(&path, Some(4)).unwrap() {
            ReadOutcome::TooLarge(size) => assert_eq!(size, 10),
            _ => panic!("expected TooLarge"),
        }
        match read_limited(&path, Some(10)).unwrap() {
            ReadOutcome::Content(content) => assert_eq!(content, b"0123456789"),
            _ => panic!("expected Content"),
        }
        match read_limited(&path, None).unwrap() {
            ReadOutcome::Content(content) => assert_eq!(content.len(), 10),
            _ => panic!("expected Content"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_limited_skips_directories() {
        let dir = temp_dir("dir-read");
        // On Unix a directory opens and is rejected by the metadata check; on Windows
        // the open itself is refused.
        match read_limited(&dir, None) {
            Ok(ReadOutcome::NotRegular) | Err(_) => {}
            Ok(ReadOutcome::Content(_)) | Ok(ReadOutcome::TooLarge(_)) => {
                panic!("a directory must not be read")
            }
        }
        assert!(read_limited(&dir.join("missing"), None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_respects_the_file_cap() {
        let dir = temp_dir("walk-files");
        fs::create_dir_all(dir.join("d1")).unwrap();
        for i in 0..5 {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }
        fs::write(dir.join("d1").join("nested"), b"x").unwrap();

        let limits = Limits {
            max_files: Some(2),
            ..Limits::default()
        };
        let mut state = empty_state();
        walk(&dir, 0, &limits, &mut state);

        assert_eq!(state.paths.len(), 2);
        assert!(state.truncated);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_respects_the_depth_cap() {
        let dir = temp_dir("walk-depth");
        fs::create_dir_all(dir.join("d1")).unwrap();
        fs::write(dir.join("d1").join("nested"), b"x").unwrap();

        let limits = Limits {
            max_depth: Some(0),
            ..Limits::default()
        };
        let mut state = empty_state();
        walk(&dir, 0, &limits, &mut state);

        assert!(state.paths.is_empty());
        assert!(state.depth_capped);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walk_does_not_follow_symlinks() {
        let dir = temp_dir("walk-link");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub").join("a"), b"x").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, dir.join("sub").join("loop")).unwrap();
        #[cfg(windows)]
        if std::os::windows::fs::symlink_dir(&dir, dir.join("sub").join("loop")).is_err() {
            // Creating symlinks needs a privilege; nothing to check here.
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let mut state = empty_state();
        walk(&dir, 0, &Limits::default(), &mut state);

        assert_eq!(state.paths.len(), 1, "only sub/a should be analysed");
        assert_eq!(state.skipped_links, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
