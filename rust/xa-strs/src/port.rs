//! The Rust port of `xanalyzer/strscan.py`.
//!
//! Behaviour is byte-for-byte the same as the Python source: the same regexes, the same
//! left-to-right non-overlapping matching, the same base64/hex filtering, and the same
//! word-for-word `windows_style_file_size` formatting (including Python's float repr).

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use regex::bytes::Regex;

use crate::pynum::Num;

fn strs_re(minstrlen: i64) -> Regex {
    Regex::new(&format!(r"[\x20-\x7e]{{{},}}", minstrlen)).expect("valid pattern")
}

fn wide_strs_re(minstrlen: i64) -> Regex {
    Regex::new(&format!(r"(?:[\x20-\x7e]\x00){{{},}}", minstrlen)).expect("valid pattern")
}

fn b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{14,}={0,2}").expect("valid pattern"))
}

fn hex_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:[A-Fa-f0-9]{2}){5,}").expect("valid pattern"))
}

fn hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:[A-Fa-f0-9]{2}){5,}").expect("valid pattern"))
}

fn wide_b64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[A-Za-z0-9+/]\x00){14,}(?:=\x00){0,2}").expect("valid pattern")
    })
}

fn wide_hex_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:(?:[A-Fa-f0-9]\x00){2}){5,}").expect("valid pattern"))
}

fn wide_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:(?:[A-Fa-f0-9]\x00){2}){5,}").expect("valid pattern"))
}

fn find_all(re: &Regex, content: &[u8]) -> Vec<Vec<u8>> {
    re.find_iter(content)
        .map(|m| m.as_bytes().to_vec())
        .collect()
}

/// Port of `find_strs` (`xanalyzer/strscan.py:16`).
///
/// `minstrlen` defaults to `4` in the source.
pub fn find_strs(content: Vec<u8>, minstrlen: i64) -> Result<Vec<Vec<u8>>, String> {
    Ok(find_all(&strs_re(minstrlen), &content))
}

/// Port of `find_wide_strs` (`xanalyzer/strscan.py:21`).
///
/// `minstrlen` defaults to `4` in the source.
pub fn find_wide_strs(content: Vec<u8>, minstrlen: i64) -> Result<Vec<Vec<u8>>, String> {
    Ok(find_all(&wide_strs_re(minstrlen), &content))
}

/// Port of `find_special_strs` (`xanalyzer/strscan.py:28`).
pub fn find_special_strs(content: Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    let mut out: Vec<Vec<u8>> = b64_re()
        .find_iter(&content)
        .map(|m| m.as_bytes().to_vec())
        // `re.match` is anchored at the start: a base64 candidate that begins with
        // five or more hex bytes is really a hex string.
        .filter(|s| !hex_prefix_re().is_match(s))
        .collect();
    out.extend(find_all(hex_re(), &content));
    Ok(out)
}

/// Port of `find_special_wide_strs` (`xanalyzer/strscan.py:41`).
pub fn find_special_wide_strs(content: Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    let mut out: Vec<Vec<u8>> = wide_b64_re()
        .find_iter(&content)
        .map(|m| m.as_bytes().to_vec())
        .filter(|s| !wide_hex_prefix_re().is_match(s))
        .collect();
    out.extend(find_all(wide_hex_re(), &content));
    Ok(out)
}

const UNITS: [&str; 8] = ["字节", "KB", "MB", "GB", "TB", "PB", "EB", "ZB"];

/// Python's `str(float)`: shortest round-trip, always with a `.` or an exponent.
fn py_float(x: f64) -> String {
    if x.is_nan() {
        return "nan".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }
    if x == 0.0 {
        return if x.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    let abs = x.abs();
    if !(1e-4..1e16).contains(&abs) {
        // Python switches to exponent notation outside this range.
        let s = format!("{:e}", x);
        if let Some((mantissa, exp)) = s.split_once('e') {
            let exp: i32 = exp.parse().unwrap_or(0);
            let sign = if exp < 0 { '-' } else { '+' };
            return format!("{}e{}{:02}", mantissa, sign, exp.abs());
        }
        return s;
    }
    let s = format!("{}", x);
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{}.0", s)
    }
}

/// Python's `str()` for the int-or-float value the source received.
fn py_str(n: Num) -> String {
    match n {
        Num::Int(i) => i.to_string(),
        Num::Float(x) => py_float(x),
    }
}

fn group_digits(digits: &str) -> String {
    let (sign, digits) = match digits.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", digits),
    };
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3 + 1);
    out.push_str(sign);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

/// Python's `format(value, ",")`.
fn py_format_comma(n: Num) -> String {
    match n {
        Num::Int(i) => group_digits(&i.to_string()),
        Num::Float(x) => {
            let s = py_float(x);
            match s.split_once('.') {
                Some((int_part, frac)) if !s.contains('e') && !s.contains('E') => {
                    format!("{}.{}", group_digits(int_part), frac)
                }
                _ => s,
            }
        }
    }
}

fn pad4(s: &str) -> String {
    let mut taken: String = s.chars().take(4).collect();
    while taken.chars().count() < 4 {
        taken.push('0');
    }
    taken
}

/// Port of `windows_style_file_size` (`xanalyzer/strscan.py:57`).
pub fn windows_style_file_size(tmp_size: Num) -> Result<String, String> {
    let zero = match tmp_size {
        Num::Int(0) => true,
        Num::Float(x) => x == 0.0,
        _ => false,
    };
    if zero {
        return Ok("0 字节".to_string());
    }

    let bytes_size = format!(" ({} 字节)", py_format_comma(tmp_size));
    if tmp_size.f() < 1024.0 {
        return Ok(format!("{} 字节{}", py_str(tmp_size), bytes_size));
    }

    let mut size = tmp_size.f();
    let mut chosen: Option<(&str, f64)> = None;
    for unit in UNITS {
        if size.abs() < 1000.0 {
            chosen = Some((unit, size));
            break;
        }
        size /= 1024.0;
    }
    let (unit, formatted) = match chosen {
        Some(pair) => pair,
        None => ("YB", size),
    };

    if unit == "YB" && formatted >= 1000.0 {
        return Ok(format!("{} YB{}", py_float(formatted), bytes_size));
    }

    let text = py_float(formatted);
    let head: String = text.chars().take(3).collect();
    let formatted_size = if head.contains('.') {
        pad4(&text)
    } else {
        head
    };

    Ok(format!("{} {}{}", formatted_size, unit, bytes_size))
}
