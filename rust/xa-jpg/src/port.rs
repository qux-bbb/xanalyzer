//! The Rust port of `xanalyzer/jpg_info.py`.
//!
//! Same bytes, same keys, same order: a JPEG whose tail is exactly FFD9 is fine;
//! anything else reports where the real image could have ended and what follows.

#![forbid(unsafe_code)]

use serde_json::{Map, Value, json};

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&i| &haystack[i..i + needle.len()] == needle)
}

pub fn jpg_tail_info(content: Vec<u8>) -> Result<serde_json::Value, String> {
    let ffd9: [u8; 2] = [0xFF, 0xD9];
    let mut out = Map::new();
    out.insert("is_weird".to_string(), json!(false));
    out.insert("has_ffd9".to_string(), json!(true));

    if content.ends_with(&ffd9) {
        return Ok(Value::Object(out));
    }

    out.insert("is_weird".to_string(), json!(true));
    match rfind(&content, &ffd9) {
        None => {
            out.insert("has_ffd9".to_string(), json!(false));
        }
        Some(pos) => {
            let possible_jpg_size = pos + 2;
            let possible_extra_size = content.len() - possible_jpg_size;
            let tail = &content[possible_jpg_size..];
            let extra = if tail.len() < 6 {
                tail.to_vec()
            } else {
                let mut v = tail[..6].to_vec();
                v.extend_from_slice(b"...");
                v
            };
            out.insert("possible_jpg_size".to_string(), json!(possible_jpg_size));
            out.insert(
                "possible_extra_size".to_string(),
                json!(possible_extra_size),
            );
            out.insert("extra".to_string(), json!({ "$bytes": extra }));
        }
    }

    Ok(Value::Object(out))
}
