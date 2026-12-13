//! The Rust port of `xanalyzer/cert_info.py`.
//!
//! Parses the same Authenticode fields the source takes from signify: subject, issuer,
//! decimal serial, signing time (RFC 3161 timestamp or legacy countersignature), and
//! validity dates. Dual-signed files keep the second signature in a nested PKCS#7
//! inside an unsigned attribute (SPC_NESTED_SIGNATURE), and signify walks those by
//! default; so do we.

#![forbid(unsafe_code)]

use authenticode::PeTrait;
use der::{Decode, Encode, SliceReader, Tag, Tagged};
use object::read::pe::{PeFile32, PeFile64};
use serde_json::{Value, json};

const NESTED_SIGNATURE_OID: &str = "1.3.6.1.4.1.311.2.4.1";
/// Microsoft's RFC 3161 timestamp attribute (what signify reads).
const RFC3161_TIMESTAMP_OID: &str = "1.3.6.1.4.1.311.3.3.1";
/// PKCS#7 legacy countersignature attribute.
const COUNTERSIGNATURE_OID: &str = "1.2.840.113549.1.9.6";
/// `signingTime`, inside the countersigner's signed attributes.
const SIGNING_TIME_OID: &str = "1.2.840.113549.1.9.5";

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

/// OID -> LDAP short name, exactly the table `signify` uses (`x509/oids.py`).
fn dn_key(oid: &der::asn1::ObjectIdentifier) -> String {
    match oid.to_string().as_str() {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "EMAIL",
        other => other,
    }
    .to_string()
}

/// RFC 2253 escaping, as `signify` implements it.
fn dn_value(value: &der::asn1::Any) -> String {
    let raw = value.value();
    let tag = value.tag();
    let text = match (tag.class(), tag.number().0) {
        (der::Class::Universal, 12 | 18 | 19 | 22) => String::from_utf8_lossy(raw).into_owned(),
        (der::Class::Universal, 20) => raw.iter().map(|byte| char::from(*byte)).collect(),
        (der::Class::Universal, 30) => String::from_utf16_lossy(
            &raw.as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect::<Vec<_>>(),
        ),
        (der::Class::Universal, 28) => raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|quad| u32::from_be_bytes(*quad))
            .filter_map(char::from_u32)
            .collect(),
        _ => String::from_utf8_lossy(raw).into_owned(),
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, ',' | '+' | '"' | '<' | '>' | ';' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    if out.starts_with('#') {
        out.insert(0, '\\');
    }
    if out.ends_with(' ') {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

/// `subject.dn` / `issuer.dn` from `signify`: most specific RDN first, one attribute each.
fn name_text(name: &x509_cert::name::Name) -> String {
    let mut parts = Vec::new();
    let rdns: Vec<_> = name.iter_rdn().collect();
    for rdn in rdns.into_iter().rev() {
        if let Some(attribute) = rdn.iter().next() {
            parts.push(format!(
                "{}={}",
                dn_key(&attribute.oid),
                dn_value(&attribute.value)
            ));
        }
    }
    parts.join(", ")
}

/// `str(datetime)` is `2020-01-07 00:00:00+00:00`; x509-cert prints RFC 3339.
fn date_text(time: &x509_cert::time::Time) -> String {
    let raw = time.to_string();
    raw.replace('T', " ").trim_end_matches('Z').to_string() + "+00:00"
}

/// Minimal BER reader. Timestamp blobs from Microsoft use indefinite lengths and
/// constructed octet strings, which the strict DER decoder rejects; the fields we need
/// are shallow, so a small TLV walk is enough.
mod ber {
    pub struct Tlv<'a> {
        pub tag: u8,
        pub value: &'a [u8],
    }

    impl Tlv<'_> {
        pub fn constructed(&self) -> bool {
            self.tag & 0x20 != 0
        }
    }

    /// Reads one TLV at `pos`, returning it and the offset of the next one.
    pub fn read(data: &[u8], pos: usize) -> Option<(Tlv<'_>, usize)> {
        let tag = *data.get(pos)?;
        let mut offset = pos + 1;
        if tag & 0x1f == 0x1f {
            while *data.get(offset)? & 0x80 != 0 {
                offset += 1;
            }
            offset += 1;
        }
        let first = *data.get(offset)?;
        offset += 1;
        if first == 0x80 {
            // Indefinite length: children, then an end-of-contents marker.
            let start = offset;
            let mut end = offset;
            while data.get(end) != Some(&0) || data.get(end + 1) != Some(&0) {
                let (_, next) = read(data, end)?;
                if next <= end {
                    return None;
                }
                end = next;
            }
            return Some((
                Tlv {
                    tag,
                    value: data.get(start..end)?,
                },
                end + 2,
            ));
        }
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            let end = offset.checked_add(count)?;
            let bytes = data.get(offset..end)?;
            offset = end;
            bytes.iter().try_fold(0usize, |acc, byte| {
                acc.checked_mul(256)?.checked_add(usize::from(*byte))
            })?
        };
        let end = offset.checked_add(length)?;
        Some((
            Tlv {
                tag,
                value: data.get(offset..end)?,
            },
            end,
        ))
    }

    pub fn children(data: &[u8]) -> Option<Vec<Tlv<'_>>> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let (tlv, next) = read(data, pos)?;
            out.push(tlv);
            pos = next;
        }
        Some(out)
    }
}

/// `str(datetime)` for a UTCTime/GeneralizedTime, truncated to seconds like the source.
/// Fractional seconds are accepted but dropped; both sides print whole seconds.
fn time_text(tag: Tag, raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let (year, rest) = match tag {
        Tag::UtcTime => {
            let year: i32 = text.get(..2)?.parse().ok()?;
            let year = if year >= 50 { 1900 + year } else { 2000 + year };
            (year, text.get(2..)?)
        }
        Tag::GeneralizedTime => {
            let year: i32 = text.get(..4)?.parse().ok()?;
            (year, text.get(4..)?)
        }
        _ => return None,
    };
    if !rest.ends_with('Z') {
        return None;
    }
    let month: u32 = rest.get(..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let minute: u32 = rest.get(6..8)?.parse().ok()?;
    let second: u32 = rest.get(8..10)?.parse().ok()?;
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}+00:00"
    ))
}

fn asn1_time(value: &der::asn1::Any) -> Option<String> {
    time_text(value.tag(), value.value())
}

/// RFC 3161 timestamp: ContentInfo -> SignedData -> TSTInfo.genTime.
///
/// Walked with BER rather than `cms`: these blobs often carry indefinite lengths and
/// CRLs that the strict DER/CMS decoder rejects.
fn rfc3161_time(value: &der::asn1::Any) -> Option<String> {
    let fields = ber::children(value.value())?;
    let signed_fields = if fields.first()?.tag == 0x06 {
        // ContentInfo: contentType, [0] EXPLICIT SignedData.
        let wrapper = fields.iter().find(|tlv| tlv.tag == 0xa0)?;
        let (signed, _) = ber::read(wrapper.value, 0)?;
        ber::children(signed.value)?
    } else {
        // Some producers put SignedData directly in the attribute.
        fields
    };
    let encap = signed_fields.get(2)?;
    let tst = econtent(encap)?;
    tst_info_time(&tst)
}

/// `EncapsulatedContentInfo ::= SEQUENCE { eContentType, [0] EXPLICIT OCTET STRING }`.
fn econtent(encap: &ber::Tlv<'_>) -> Option<Vec<u8>> {
    let fields = ber::children(encap.value)?;
    let wrapper = fields.iter().find(|tlv| tlv.tag == 0xa0)?;
    let (string, _) = ber::read(wrapper.value, 0)?;
    octets(&string)
}

/// Primitive octet strings are used as-is; constructed ones hold their segments.
fn octets(tlv: &ber::Tlv<'_>) -> Option<Vec<u8>> {
    if !tlv.constructed() {
        return Some(tlv.value.to_vec());
    }
    let mut out = Vec::new();
    for child in ber::children(tlv.value)? {
        out.extend(octets(&child)?);
    }
    Some(out)
}

/// Only the first five TSTInfo fields are needed; the rest are optional.
fn tst_info_time(blob: &[u8]) -> Option<String> {
    let (tst, _) = ber::read(blob, 0)?;
    let fields = ber::children(tst.value)?;
    let time = fields.get(4)?; // version, policy, messageImprint, serialNumber, genTime
    let tag = match time.tag {
        0x17 => Tag::UtcTime,
        0x18 => Tag::GeneralizedTime,
        _ => return None,
    };
    time_text(tag, time.value)
}

/// Legacy Authenticode countersignature: SignerInfo with a `signingTime` attribute.
fn countersignature_time(value: &der::asn1::Any) -> Option<String> {
    let signer = value.decode_as::<cms::signed_data::SignerInfo>().ok()?;
    let attributes = signer.signed_attrs.as_ref()?;
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != SIGNING_TIME_OID {
            continue;
        }
        if let Some(value) = attribute.values.get(0) {
            return asn1_time(value);
        }
    }
    None
}

fn signing_time_of(signer: &cms::signed_data::SignerInfo) -> Option<String> {
    let attributes = signer.unsigned_attrs.as_ref()?;
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != RFC3161_TIMESTAMP_OID {
            continue;
        }
        for value in attribute.values.iter() {
            if let Some(time) = rfc3161_time(value) {
                return Some(time);
            }
        }
    }
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != COUNTERSIGNATURE_OID {
            continue;
        }
        for value in attribute.values.iter() {
            if let Some(time) = countersignature_time(value) {
                return Some(time);
            }
        }
    }
    None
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
            c.tbs_certificate().serial_number() == &identifier.serial_number
                && match (
                    c.tbs_certificate().issuer().to_der(),
                    identifier.issuer.to_der(),
                ) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                }
        }) else {
            continue;
        };
        let body = cert.tbs_certificate();
        let signing_time = signing_time_of(signer);
        out.push(json!({
            "subject": name_text(body.subject()),
            "issuer": name_text(body.issuer()),
            "serial_number": hex_to_decimal(&body.serial_number().to_string()),
            "signing_time": signing_time,
            "valid_from": date_text(&body.validity().not_before),
            "valid_to": date_text(&body.validity().not_after),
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

pub fn cert_fields(content: &[u8]) -> Result<serde_json::Value, String> {
    if let Ok(pe) = PeFile64::parse(content)
        && let Some(list) = collect_table(&pe as &dyn PeTrait)
    {
        return Ok(Value::Array(list));
    }
    if let Ok(pe) = PeFile32::parse(content)
        && let Some(list) = collect_table(&pe as &dyn PeTrait)
    {
        return Ok(Value::Array(list));
    }
    if PeFile64::parse(content).is_ok() || PeFile32::parse(content).is_ok() {
        return Ok(Value::Null);
    }
    Err("pefile.PEFormatError: not a PE file".to_string())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn fields(name: &str) -> Vec<Value> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/test_data")
            .join(name);
        let content = std::fs::read(path).expect("fixture is readable");
        cert_fields(&content)
            .expect("cert_fields succeeds")
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    #[test]
    fn reads_rfc3161_signing_time() {
        let entries = fields("java.exe_");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["signing_time"], "2020-09-16 20:06:58+00:00");
    }

    #[test]
    fn signing_time_is_null_without_timestamp() {
        for name in ["Hello32.sys_", "Hello64.sys_"] {
            assert_eq!(fields(name)[0]["signing_time"], Value::Null, "{name}");
        }
    }

    /// Small DER encoder for the test below; all lengths here fit in one byte.
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        assert!(value.len() < 128, "test encoder only handles short lengths");
        let mut out = vec![tag, value.len() as u8];
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn reads_legacy_countersignature_signing_time() {
        // PKCS#7 SignerInfo carrying signingTime in its signed attributes.
        let time = tlv(0x17, b"200916200658Z"); // UTCTime
        let mut attribute = tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05],
        ); // signingTime
        attribute.extend(tlv(0x31, &time));
        let signed_attrs = tlv(0xa0, &tlv(0x30, &attribute));
        let sid = tlv(0x30, &[tlv(0x30, &[]), tlv(0x02, &[0x01])].concat());
        let digest = tlv(
            0x30,
            &tlv(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            ),
        );
        let signature_algorithm = tlv(
            0x30,
            &tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
            ),
        );
        let signature = tlv(0x04, &[0x00]);
        let mut body = tlv(0x02, &[0x01]);
        body.extend(sid);
        body.extend(digest);
        body.extend(signed_attrs);
        body.extend(signature_algorithm);
        body.extend(signature);
        let signer = tlv(0x30, &body);
        let value = der::asn1::Any::from_der(&signer).expect("SignerInfo decodes");
        assert_eq!(
            countersignature_time(&value).as_deref(),
            Some("2020-09-16 20:06:58+00:00")
        );
    }

    #[test]
    fn renders_dn_like_signify() {
        let printable = der::asn1::Any::from_der(&[0x13, 0x02, b'C', b'N']).unwrap();
        assert_eq!(dn_value(&printable), "CN");
        let escaped = der::asn1::Any::from_der(&[0x13, 0x03, b'#', b'a', b',']).unwrap();
        assert_eq!(dn_value(&escaped), "\\#a\\,");
        assert_eq!(
            dn_key(&der::asn1::ObjectIdentifier::new_unwrap("2.5.4.10")),
            "O"
        );
        assert_eq!(
            dn_key(&der::asn1::ObjectIdentifier::new_unwrap("2.5.4.15")),
            "2.5.4.15"
        );
    }

    #[test]
    fn formats_utc_and_generalized_time() {
        assert_eq!(
            time_text(Tag::UtcTime, b"200916200658Z").as_deref(),
            Some("2020-09-16 20:06:58+00:00")
        );
        assert_eq!(
            time_text(Tag::GeneralizedTime, b"20200916200658.123Z").as_deref(),
            Some("2020-09-16 20:06:58+00:00")
        );
        assert_eq!(
            time_text(Tag::UtcTime, b"990101000000Z").as_deref(),
            Some("1999-01-01 00:00:00+00:00")
        );
        assert_eq!(time_text(Tag::GeneralizedTime, b"20200916"), None);
    }

    #[test]
    fn reads_indefinite_length_tst_info() {
        // version, policy, messageImprint, serialNumber, genTime, then end-of-contents.
        let blob = [
            0x30, 0x80, 0x02, 0x01, 0x01, 0x06, 0x01, 0x2a, 0x30, 0x00, 0x02, 0x01, 0x05, 0x18,
            0x0f, b'2', b'0', b'2', b'0', b'0', b'9', b'1', b'6', b'2', b'0', b'0', b'6', b'5',
            b'8', b'Z', 0x00, 0x00,
        ];
        assert_eq!(
            tst_info_time(&blob).as_deref(),
            Some("2020-09-16 20:06:58+00:00")
        );
    }
}
