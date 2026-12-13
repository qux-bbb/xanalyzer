//! The Rust port of `xanalyzer/pe_info.py`.
//!
//! Byte-for-byte the same fields as the Python source: pe_size (certificate table or
//! last section), compile_time in UTC, the CodeView PDB path, the export name for DLLs,
//! section names, the import list without by-ordinal entries, and the version resource
//! as pefile prints it (StringTable entries in resource order, then Translation).

#![forbid(unsafe_code)]

use goblin::pe::PE;
use serde_json::{Map, Value, json};

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `datetime.fromtimestamp(ts, tz=utc).strftime("%Y-%m-%d %H:%M:%S UTC")`
fn compile_time(ts: u32) -> String {
    let days = (ts / 86400) as i64;
    let secs = ts % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn strip_nuls(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| *b != 0)
        .map_or(start, |index| index + 1);
    bytes[start..end].to_vec()
}

struct VInfo {
    items: Vec<(String, String)>,
}

impl<'a> pelite::resources::version_info::Visit<'a> for VInfo {
    fn string(&mut self, key: &'a [u16], value: &'a [u16]) {
        self.items.push((
            String::from_utf16_lossy(key),
            String::from_utf16_lossy(value),
        ));
    }

    fn var(&mut self, key: &'a [u16], value: &'a [u16]) {
        // pefile keeps one formatted word pair per Var entry (the last one), and
        // emits nothing at all when the entry has no pair.
        if value.len() < 2 {
            return;
        }
        let word1 = value[value.len() - 2];
        let word2 = value[value.len() - 1];
        self.items.push((
            String::from_utf16_lossy(key),
            format!("0x{:04x} 0x{:04x}", word1, word2),
        ));
    }
}

macro_rules! version_info {
    ($m:ident, $content:expr) => {{
        use pelite::$m::Pe as _;
        let mut items: Vec<(String, String)> = Vec::new();
        if let Ok(file) = pelite::$m::PeFile::from_bytes($content) {
            if let Ok(resources) = file.resources() {
                if let Ok(info) = resources.version_info() {
                    let mut vinfo = VInfo { items: Vec::new() };
                    info.visit(&mut vinfo);
                    items = vinfo.items;
                }
            }
        }
        items
    }};
}

pub fn pe_info(content: &[u8], exts: &[String]) -> Result<serde_json::Value, String> {
    let pe = PE::parse(content).map_err(|e| format!("pefile.PEFormatError: {e}"))?;

    let optional_header = pe
        .header
        .optional_header
        .ok_or_else(|| "pefile.PEFormatError: no optional header".to_string())?;

    // pe_size: the certificate table when present, else the end of the last section.
    let pe_size = if pe.sections.is_empty() {
        Value::Null
    } else {
        let mut size: u64 = 0;
        if let Some(dir) = optional_header.data_directories.get_certificate_table()
            && dir.size != 0
            && dir.virtual_address != 0
        {
            size = dir.virtual_address as u64 + dir.size as u64;
        }
        if size == 0 {
            let last = pe.sections.last().expect("non-empty");
            size = last.pointer_to_raw_data as u64 + last.size_of_raw_data as u64;
        }
        json!(size)
    };

    let compile = compile_time(pe.header.coff_header.time_date_stamp);

    // PDB path from a CodeView entry, NULs stripped.
    let mut pdb_path: Option<String> = None;
    if let Some(debug) = &pe.debug_data {
        let bytes = debug
            .codeview_pdb70_debug_info
            .as_ref()
            .map(|i| i.filename)
            .or_else(|| debug.codeview_pdb20_debug_info.as_ref().map(|i| i.filename));
        if let Some(bytes) = bytes {
            let trimmed = strip_nuls(bytes);
            pdb_path = Some(
                String::from_utf8(trimmed)
                    .map_err(|_| "UnicodeDecodeError: invalid PDB path".to_string())?,
            );
        }
    }

    // The export name is only reported for a DLL, exactly like the source.
    let dll_name = if exts.len() == 1 && exts[0] == ".dll" {
        pe.export_data
            .as_ref()
            .and_then(|export| export.name)
            .map(|name| json!({ "$bytes": name.as_bytes() }))
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    let sections: Vec<Value> = pe
        .sections
        .iter()
        .map(|section| json!({ "$bytes": strip_nuls(&section.name) }))
        .collect();

    // pefile skips imports that come in by ordinal (goblin marks them "ORDINAL n", rva 0).
    let mut imports: Vec<String> = Vec::new();
    for import in &pe.imports {
        if import.name.is_empty() || import.rva == 0 || import.name.starts_with("ORDINAL ") {
            continue;
        }
        let dll = import.dll;
        let base = if dll.to_lowercase().ends_with(".dll") {
            &dll[..dll.len() - 4]
        } else {
            dll
        };
        imports.push(format!("{}.{}", base, import.name));
    }

    let versioninfo = if pe.is_64 {
        version_info!(pe64, content)
    } else {
        version_info!(pe32, content)
    };

    let mut out = Map::new();
    out.insert("pe_size".to_string(), pe_size);
    out.insert("compile_time".to_string(), json!(compile));
    out.insert(
        "pdb_path".to_string(),
        pdb_path.map(|p| json!(p)).unwrap_or(Value::Null),
    );
    out.insert("dll_name".to_string(), dll_name);
    out.insert("sections".to_string(), Value::Array(sections));
    out.insert("imports".to_string(), json!(imports));
    out.insert(
        "versioninfo".to_string(),
        Value::Array(
            versioninfo
                .into_iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect(),
        ),
    );
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::strip_nuls;

    #[test]
    fn strip_nuls_trims_both_ends() {
        assert_eq!(strip_nuls(b"\0\0abc\0\0"), b"abc");
        assert_eq!(strip_nuls(b"abc"), b"abc");
        assert_eq!(strip_nuls(b"\0\0\0"), b"");
        assert_eq!(strip_nuls(b""), b"");
        assert_eq!(strip_nuls(b"\0a\0b\0"), b"a\0b");
    }
}
