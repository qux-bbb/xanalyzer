//! The Rust port of `xanalyzer/file_ext.py`.
//!
//! The Python source asks libmagic for a description and then maps it to extensions. This
//! port asks the vendored file(1) rules (pure-magic) and maps *their* wording to the same
//! extensions; where the wording differs, the OLE and ZIP decisions are taken from the
//! content itself, exactly as libmagic does.

#![forbid(unsafe_code)]

use std::io::{Cursor, Read};
use std::sync::OnceLock;

use memchr::memmem;
use pure_magic::MagicDb;
use serde_json::json;

static MAGIC_DB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/magic.bin"));

pub(crate) fn magic_db() -> &'static MagicDb {
    static DB: OnceLock<MagicDb> = OnceLock::new();
    DB.get_or_init(|| MagicDb::deserialize(&mut &MAGIC_DB[..]).expect("embedded magic database"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memmem::find(haystack, needle).is_some()
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// The SummaryInformation `Creating Application` value (PID 18).
pub(crate) fn app_name(content: &[u8]) -> Option<String> {
    let mut compound = cfb::CompoundFile::open(Cursor::new(content)).ok()?;
    let mut stream = compound.open_stream("/\u{5}SummaryInformation").ok()?;
    let mut data = Vec::new();
    stream.read_to_end(&mut data).ok()?;

    let word = |offset: usize| -> Option<u32> {
        data.get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if data.get(0..2).map(|b| u16::from_le_bytes([b[0], b[1]])) != Some(0xFFFE) {
        return None;
    }
    let section_offset = word(28 + 16)? as usize;
    let count = word(section_offset + 4)? as usize;
    for i in 0..count {
        let entry = section_offset + 8 + i * 8;
        if word(entry) != Some(18) {
            continue; // PID 18 = Creating Application
        }
        let value_offset = word(entry + 4)? as usize;
        let value = section_offset + value_offset;
        let length = word(value + 4)? as usize;
        let raw = data.get(value + 8..value + 8 + length)?;
        let utf16 = raw.len() >= 2 && raw.chunks(2).all(|pair| pair.len() < 2 || pair[1] == 0);
        let text = if utf16 {
            let units: Vec<u16> = raw
                .chunks(2)
                .map(|pair| u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
                .take_while(|unit| *unit != 0)
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw.split(|b| *b == 0).next().unwrap_or(&[])).to_string()
        };
        return Some(text);
    }
    None
}

pub(crate) fn written_by_wps(content: &[u8]) -> bool {
    app_name(content).is_some_and(|name| name.contains("WPS"))
}
fn zip_extension(content: &[u8]) -> Option<&'static str> {
    let mut archive = zip::ZipArchive::new(Cursor::new(content)).ok()?;
    let mut names = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i)
            && let Ok(name) = file.name()
        {
            names.push(name.to_string());
        }
    }
    let has = |wanted: &str| names.iter().any(|n| n == wanted);
    if has("AndroidManifest.xml") {
        Some(".apk")
    } else if has("[Content_Types].xml") {
        if has("word/document.xml") {
            Some(".docx")
        } else if has("xl/workbook.xml") {
            Some(".xlsx")
        } else if has("ppt/presentation.xml") {
            Some(".pptx")
        } else {
            Some(".zip")
        }
    } else {
        Some(".zip")
    }
}

fn exts_for(message: &str, content: &[u8]) -> Vec<String> {
    let one = |ext: &str| vec![ext.to_string()];

    if message.starts_with("PE32+ executable for MS Windows")
        || message.starts_with("PE32 executable for MS Windows")
    {
        if message.contains("(DLL)") {
            return one(".dll");
        }
        if message.contains("(native)") {
            return one(".sys");
        }
        return one(".exe");
    }

    if message.starts_with("OLE 2 Compound Document") {
        let wps = written_by_wps(content);
        if message.contains("Windows Installer") {
            return one(".msi");
        }
        if contains(content, &utf16le("WordDocument")) {
            return if wps {
                vec![".doc".to_string(), ".wps".to_string()]
            } else {
                one(".doc")
            };
        }
        if contains(content, &utf16le("Workbook")) {
            return if wps {
                vec![".xls".to_string(), ".et".to_string()]
            } else {
                one(".xls")
            };
        }
        if contains(content, &utf16le("PowerPoint Document")) {
            return if wps {
                vec![".ppt".to_string(), ".dps".to_string()]
            } else {
                one(".ppt")
            };
        }
        return Vec::new();
    }

    if message.starts_with("Zip archive data") {
        return zip_extension(content)
            .map(one)
            .unwrap_or_else(|| one(".zip"));
    }
    if message.starts_with("Android package (APK)") {
        return one(".apk");
    }
    if message.starts_with("Microsoft Word 2007+") {
        return one(".docx");
    }
    if message.starts_with("Microsoft Excel 2007+") {
        return one(".xlsx");
    }
    if message.starts_with("Microsoft PowerPoint 2007+") {
        return one(".pptx");
    }
    if message.starts_with("PDF document") {
        return one(".pdf");
    }
    if message.starts_with("7-zip archive data") {
        return one(".7z");
    }
    if message.starts_with("RAR archive data") {
        return one(".rar");
    }
    if message.starts_with("gzip compressed data") {
        return vec![".gz".to_string(), ".tar.gz".to_string()];
    }
    if message.starts_with("PNG image data") {
        return one(".png");
    }
    if message.starts_with("JPEG image data") {
        return one(".jpg");
    }
    if message.starts_with("PC bitmap") {
        return one(".bmp");
    }
    if message.starts_with("GIF image data") {
        return one(".gif");
    }
    if message.starts_with("Audio file with ID3") {
        return one(".mp3");
    }
    if message.starts_with("ISO Media, MP4 Base Media") {
        return one(".mp4");
    }
    if message.starts_with("Macromedia Flash Video") {
        return one(".flv");
    }
    if message.starts_with("RIFF (little-endian) data, AVI") {
        return one(".avi");
    }
    if message.starts_with("ASCII text") || message.starts_with("UTF-8 text") {
        return one(".txt");
    }
    if message.starts_with("pcap capture file") || message.starts_with("tcpdump capture file") {
        return one(".pcap");
    }
    if message.starts_with("pcapng capture file") || message.starts_with("pcap-ng capture file") {
        return one(".pcapng");
    }
    if message.starts_with("Bourne-Again shell script") || message.starts_with("POSIX shell script")
    {
        return one(".sh");
    }
    if message.starts_with("MS-DOS executable") {
        return one(".exe");
    }
    Vec::new()
}

pub(crate) fn magic_message(content: &[u8]) -> Result<String, String> {
    let magic = magic_db()
        .best_magic_slice(content, None)
        .map_err(|e| format!("RuntimeError: {e}"))?;
    Ok(magic.message())
}

pub fn guess_ext(content: Vec<u8>) -> Result<serde_json::Value, String> {
    let magic = magic_db()
        .best_magic_slice(&content, None)
        .map_err(|e| format!("RuntimeError: {e}"))?;
    Ok(json!(exts_for(&magic.message(), &content)))
}
