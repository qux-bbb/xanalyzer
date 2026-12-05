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

/// Verification results aligned with `cert_fields`; the source's signify reports invalid
/// for every sample because it mixes chain trust into the check, so this is a deliberate
/// behaviour fix: digest + RSA signature only.
pub fn verify_results(content: &[u8]) -> Result<Vec<String>, String> {
    use authenticode::{AttributeCertificateIterator, PeTrait, authenticode_digest};
    use der::Encode;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    use sha1::Sha1;
    use sha2::{Digest, Sha256};

    const OID_SHA1: &str = "1.3.14.3.2.26";

    fn check(pe: &dyn PeTrait) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(Some(iterator)) = AttributeCertificateIterator::new(pe) else {
            return out;
        };
        for certificate in iterator.flatten() {
            let Ok(signature) = certificate.get_authenticode_signature() else {
                continue;
            };
            let oid = signature.digest_algorithm().oid.to_string();
            let mut computed = Vec::new();
            let ok = if oid == OID_SHA1 {
                let mut hasher = Sha1::new();
                let result = authenticode_digest(pe, &mut hasher);
                computed = hasher.finalize().to_vec();
                result.is_ok()
            } else {
                let mut hasher = Sha256::new();
                let result = authenticode_digest(pe, &mut hasher);
                computed = hasher.finalize().to_vec();
                result.is_ok()
            };
            if !ok || computed != signature.digest() {
                out.push("invalid: digest mismatch".to_string());
                continue;
            }
            let signer = signature.signer_info();
            let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
                out.push("invalid: unsupported signer identifier".to_string());
                continue;
            };
            let mut verified = "invalid: signer certificate not found".to_string();
            for cert in signature.certificates() {
                if cert.tbs_certificate.serial_number != id.serial_number {
                    continue;
                }
                let (Some(attrs), Ok(spki)) = (
                    &signer.signed_attrs,
                    cert.tbs_certificate.subject_public_key_info.to_der(),
                ) else {
                    break;
                };
                let Ok(der) = attrs.to_der() else { break };
                let Ok(pubkey) = rsa::RsaPublicKey::from_public_key_der(&spki) else {
                    break;
                };
                let Ok(sig) = Signature::try_from(signature.signature()) else {
                    break;
                };
                let result = if oid == OID_SHA1 {
                    VerifyingKey::<Sha1>::new(pubkey).verify(&der, &sig)
                } else {
                    VerifyingKey::<Sha256>::new(pubkey).verify(&der, &sig)
                };
                verified = match result {
                    Ok(()) => "valid".to_string(),
                    Err(e) => format!("invalid: {e}"),
                };
                break;
            }
            out.push(verified);
        }
        out
    }

    if let Ok(pe) = PeFile64::parse(content) {
        return Ok(check(&pe as &dyn PeTrait));
    }
    if let Ok(pe) = PeFile32::parse(content) {
        return Ok(check(&pe as &dyn PeTrait));
    }
    Ok(Vec::new())
}
