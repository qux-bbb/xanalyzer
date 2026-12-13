//! xanalyzer, rewritten in Rust.
//!
//! Mirrors `python -m xanalyzer.main`: same arguments, same log lines, same order of
//! work. The pieces come from the ported unit crates; the description text is the rule
//! engine's own wording (see the migration notes).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Local;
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
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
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
        use std::io::Write;
        let _ = write!(file, "{line}{NL}");
    }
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
        let mut data = Vec::new();
        for item in items {
            data.extend_from_slice(&map(item));
            data.extend_from_slice(tail);
        }
        if fs::write(ctx.data_path.join(&name), &data).is_ok() {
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
    let mut out = String::from("'");
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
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

fn md5_hex(content: &[u8]) -> String {
    use md5::Digest;
    format!("{:x}", md5::Md5::digest(content))
}

fn sha256_hex(content: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(content))
}

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for child in children {
        walk(&child, out);
    }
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
    let info = match pe::pe_info(content.to_vec(), exts.to_vec()) {
        Ok(info) => info,
        Err(e) => {
            warning!("{e}");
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
        info!("compile time: {}", time);
    }
    if let Some(pdb) = info.get("pdb_path").and_then(Value::as_str) {
        info!("pdb path: {}", pdb);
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
            info!("    \"{}\": \"{}\"", name, value);
        }
    }

    if let Ok(Value::Array(certs)) = cert::cert_fields(content.to_vec()) {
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
            info!("    Subject: {}", field("subject"));
            info!("    Issuer: {}", field("issuer"));
            info!("    Serial number: {}", field("serial_number"));
            if cert.get("signing_time").map(Value::is_null).unwrap_or(true) {
                warning!("    Can not get signing time, please view it manually");
            } else {
                info!("    Signing time: {}", field("signing_time"));
            }
            info!("    Valid from: {}", field("valid_from"));
            info!("    Valid to: {}", field("valid_to"));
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
    if let Ok(Some(list)) = packer::packer_result(
        content.to_vec(),
        PEID_DB.to_string(),
        YARA_SOURCE.to_string(),
    ) {
        info!("packer: {}", py_repr_list_str(&list));
        packers = list;
    }

    if exts == [".exe"] {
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

fn walk_resources(
    dir: pelite::resources::Directory<'_>,
    type_id: Option<u32>,
    out: &mut Vec<String>,
) {
    use pelite::resources::{Entry, Name};

    for entry in dir.entries() {
        let id = match entry.name() {
            Ok(Name::Id(id)) => Some(id),
            _ => None,
        };
        match entry.entry() {
            Ok(Entry::Directory(child)) => walk_resources(child, type_id.or(id), out),
            Ok(Entry::DataEntry(data)) => {
                let mut exts: Vec<String> = Vec::new();
                if let Ok(bytes) = data.bytes()
                    && let Ok(value) = filetype::guess_ext(bytes.to_vec())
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
        walk_resources(root, None, &mut out);
        return Some(out);
    }
    if let Ok(file) = Pe32::from_bytes(content)
        && let Ok(resources) = file.resources()
        && let Ok(root) = resources.root()
    {
        walk_resources(root, None, &mut out);
        return Some(out);
    }
    None
}
fn analyze_elf(content: &[u8], file_size: usize) -> Vec<String> {
    if let Ok(elf_size) = elf::elf_size(content.to_vec()) {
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
    match elf::elf_packer(content.to_vec()) {
        Ok(Some(packers)) => {
            info!("packer: {}", py_repr_list_str(&packers));
            packers
        }
        _ => Vec::new(),
    }
}
fn analyze_jpg(content: &[u8]) {
    let Ok(info) = jpg::jpg_tail_info(content.to_vec()) else {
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

fn analyze_file(path: &Path, minstrlen: i64) {
    info!("processing {}", path.display());
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(e) => {
            warning!("{}: {}", path.display(), e);
            return;
        }
    };
    let file_size = content.len();

    info!("md5: {}", md5_hex(&content));
    info!("sha256: {}", sha256_hex(&content));

    let file_type = describe(&content).unwrap_or_else(|_| "data".to_string());
    let exts = filetype::guess_ext(content.clone())
        .map(|v| exts_of(&v))
        .unwrap_or_default();

    info!("file type: {}", file_type);
    info!("possible extension names: {}", py_repr_list_str(&exts));
    info!("file size: {}(0x{:x})", file_size, file_size);
    let size_text =
        strs::windows_style_file_size(Num::Int(file_size as i64)).unwrap_or_else(|_| String::new());
    info!("windows style file size: {}", size_text);

    let strs = strs::find_strs(content.clone(), minstrlen).unwrap_or_default();
    if !strs.is_empty() {
        info!("str num: {}", strs.len());
    }
    let wide = strs::find_wide_strs(content.clone(), minstrlen).unwrap_or_default();
    if !wide.is_empty() {
        info!("wide str num: {}", wide.len());
    }
    let special = strs::find_special_strs(content.clone()).unwrap_or_default();
    if !special.is_empty() {
        info!("special strs num: {}", special.len());
    }
    let special_wide = strs::find_special_wide_strs(content.clone()).unwrap_or_default();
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

fn analyze_url(url: &str, deep: bool) {
    info!("processing {}", url);
    match urlscan::url_scan(url.to_string(), deep) {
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
                            info!("request: {}", text);
                        } else {
                            warning!("{}", text);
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
        Err(e) => warning!("{e}"),
    }
    info!("{}", "-".repeat(80));
}
const USAGE: &str = "usage: xanalyzer [-h] (-f FILE [FILE ...] | -u URL | --version) [-s] [--deep] [--minstrlen MINSTRLEN]";

fn fail(message: &str) -> ! {
    eprintln!("{USAGE}");
    eprintln!("xanalyzer: error: {message}");
    std::process::exit(2);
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
            Local::now().format("%Y%m%d_%H%M%S")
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

    if !files.is_empty() {
        let mut paths = Vec::new();
        for file in &files {
            if !Path::new(file).exists() {
                warning!("{} does not exist!!!", file);
                continue;
            }
            walk(Path::new(file), &mut paths);
        }
        for path in paths {
            analyze_file(&path, minstrlen);
        }
    }

    if let Some(url) = url {
        analyze_url(&url, deep);
    }

    if let Some(ctx) = save_ctx() {
        info!(
            "the log and data are saved to {} folder",
            ctx.analyze_path.display()
        );
    }
}
