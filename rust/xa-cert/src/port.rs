//! The Rust port of `xanalyzer/cert_info.py`.
//!
//! Parses the same Authenticode fields the source takes from signify: subject, issuer,
//! decimal serial, signing time (the source cannot read it either), and validity dates.
//! Dual-signed files keep the second signature in a nested PKCS#7 inside an unsigned
//! attribute (SPC_NESTED_SIGNATURE), and signify walks those by default; so do we.

#![forbid(unsafe_code)]

use authenticode::PeTrait;
use der::{Decode, Encode, SliceReader};
use object::read::pe::{PeFile32, PeFile64};
use serde_json::{Value, json};

const NESTED_SIGNATURE_OID: &str = "1.3.6.1.4.1.311.2.4.1";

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

fn push_signers(signed: &cms::signed_data::SignedData, out: &mut Vec<Value>, depth: usize) {
    if depth > 4 {
        return;
    }
    let certificates: Vec<_> = signed
        .certificates
        .as_ref()
        .map(|set| {
            set.0
                .iter()
                .filter_map(|choice| match choice {
                    cms::cert::CertificateChoices::Certificate(cert) => Some(cert),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    for signer in signed.signer_infos.0.iter() {
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(identifier) = &signer.sid
        else {
            continue;
        };
        let Some(cert) = certificates.iter().find(|c| {
            c.tbs_certificate.serial_number == identifier.serial_number
                && match (
                    c.tbs_certificate.issuer.to_der(),
                    identifier.issuer.to_der(),
                ) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                }
        }) else {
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

    // The second signature of a dual-signed file is a nested PKCS#7 here.
    for signer in signed.signer_infos.0.iter() {
        let Some(attributes) = &signer.unsigned_attrs else {
            continue;
        };
        for attribute in attributes.iter() {
            if attribute.oid.to_string() != NESTED_SIGNATURE_OID {
                continue;
            }
            for value in attribute.values.iter() {
                if let Ok(content) = value.decode_as::<cms::content_info::ContentInfo>()
                    && let Ok(inner) = content.content.decode_as::<cms::signed_data::SignedData>()
                {
                    push_signers(&inner, out, depth + 1);
                } else if let Ok(inner) = value.decode_as::<cms::signed_data::SignedData>() {
                    push_signers(&inner, out, depth + 1);
                }
            }
        }
    }
}

fn fields_from_pkcs7(blob: &[u8]) -> Option<Vec<Value>> {
    let mut reader = SliceReader::new(blob).ok()?;
    let info = cms::content_info::ContentInfo::decode(&mut reader).ok()?;
    let signed = info
        .content
        .decode_as::<cms::signed_data::SignedData>()
        .ok()?;
    let mut out = Vec::new();
    push_signers(&signed, &mut out, 0);
    Some(out)
}

/// Walks the certificate table; `None` means the file has no signature table.
fn collect_table(pe: &dyn PeTrait) -> Option<Vec<Value>> {
    let range = match pe.certificate_table_range() {
        Ok(Some(range)) => range,
        _ => return None,
    };
    let table = pe.data().get(range)?;
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + 8 <= table.len() {
        let length = u32::from_le_bytes([
            table[offset],
            table[offset + 1],
            table[offset + 2],
            table[offset + 3],
        ]) as usize;
        let revision = u16::from_le_bytes([table[offset + 4], table[offset + 5]]);
        let certificate_type = u16::from_le_bytes([table[offset + 6], table[offset + 7]]);
        if length < 8 || offset + length > table.len() {
            break;
        }
        if revision == 0x0200
            && certificate_type == 0x0002
            && let Some(entries) = fields_from_pkcs7(&table[offset + 8..offset + length])
        {
            out.extend(entries);
        }
        offset += (length + 7) & !7;
    }
    Some(out)
}

pub fn cert_fields(content: Vec<u8>) -> Result<serde_json::Value, String> {
    if let Ok(pe) = PeFile64::parse(&*content)
        && let Some(list) = collect_table(&pe as &dyn PeTrait)
    {
        return Ok(Value::Array(list));
    }
    if let Ok(pe) = PeFile32::parse(&*content)
        && let Some(list) = collect_table(&pe as &dyn PeTrait)
    {
        return Ok(Value::Array(list));
    }
    if PeFile64::parse(&*content).is_ok() || PeFile32::parse(&*content).is_ok() {
        return Ok(Value::Null);
    }
    Err("pefile.PEFormatError: not a PE file".to_string())
}
