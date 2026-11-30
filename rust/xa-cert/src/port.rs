//! The Rust port of `xanalyzer/cert_info.py`.
//!
//! Parses the same Authenticode fields the source takes from signify: subject, issuer,
//! decimal serial, signing time (the source cannot read it either), and validity dates.
//! Verification is deliberately not part of this unit: signify's `verify()` reports
//! invalid for every sample here because it mixes chain trust into the check.

#![forbid(unsafe_code)]

use authenticode::{AttributeCertificateIterator, PeTrait};
use object::read::pe::{PeFile32, PeFile64};
use serde_json::{Value, json};

/// `Int` prints as colon-separated hex; the source prints a decimal integer.
fn hex_to_decimal(hex: &str) -> String {
    let mut groups: Vec<u32> = vec![0];
    for digit in hex.chars().filter(|c| c.is_ascii_hexdigit()) {
        let mut carry = u64::from(digit.to_digit(16).unwrap_or(0));
        for group in groups.iter_mut() {
            let value = u64::from(*group) * 16 + carry;
            *group = (value % 1_000_000_000) as u32;
            carry = value / 1_000_000_000;
        }
        while carry > 0 {
            groups.push((carry % 1_000_000_000) as u32);
            carry /= 1_000_000_000;
        }
    }
    let mut out = groups.pop().map(|g| g.to_string()).unwrap_or_default();
    while let Some(group) = groups.pop() {
        out.push_str(&format!("{group:09}"));
    }
    out
}

/// x509-cert separates RDNs with `,`; the source's output has `, ` and keeps `\,` intact.
fn spaced_dn(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut escaped = false;
    for c in text.chars() {
        if c == ',' && !escaped {
            out.push_str(", ");
        } else {
            out.push(c);
        }
        escaped = c == '\\' && !escaped;
    }
    out
}

/// `str(datetime)` is `2020-01-07 00:00:00+00:00`; x509-cert prints RFC 3339.
fn date_text(time: &x509_cert::time::Time) -> String {
    let raw = time.to_string();
    raw.replace('T', " ").trim_end_matches('Z').to_string() + "+00:00"
}

fn describe(pe: &dyn PeTrait) -> Result<Option<Vec<Value>>, String> {
    let iterator = match AttributeCertificateIterator::new(pe) {
        Ok(Some(iterator)) => iterator,
        Ok(None) => return Ok(None),
        Err(e) => return Err(format!("RuntimeError: {e:?}")),
    };

    let mut out = Vec::new();
    for certificate in iterator.flatten() {
        let signature = match certificate.get_authenticode_signature() {
            Ok(signature) => signature,
            Err(_) => continue,
        };
        let signer = signature.signer_info();
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(identifier) = &signer.sid
        else {
            continue;
        };
        let Some(cert) = signature
            .certificates()
            .find(|c| c.tbs_certificate.serial_number == identifier.serial_number)
        else {
            continue;
        };
        let body = &cert.tbs_certificate;
        out.push(json!({
            "subject": spaced_dn(&body.subject.to_string()),
            "issuer": spaced_dn(&body.issuer.to_string()),
            "serial_number": hex_to_decimal(&body.serial_number.to_string()),
            "signing_time": Value::Null,
            "valid_from": date_text(&body.validity.not_before),
            "valid_to": date_text(&body.validity.not_after),
        }));
    }
    Ok(Some(out))
}

pub fn cert_fields(content: Vec<u8>) -> Result<serde_json::Value, String> {
    let result = if let Ok(pe) = PeFile64::parse(&*content) {
        describe(&pe as &dyn PeTrait)?
    } else if let Ok(pe) = PeFile32::parse(&*content) {
        describe(&pe as &dyn PeTrait)?
    } else {
        return Err("pefile.PEFormatError: not a PE file".to_string());
    };
    Ok(match result {
        Some(list) => Value::Array(list),
        None => Value::Null,
    })
}
