//! Authenticode verification used by the CLI (not part of the ported unit).
//!
//! Two separate questions are answered:
//!
//! * `signature` — does the file byte-for-byte match what the signer signed? This is
//!   digest + RSA verification only and gives the same answer on every platform.
//! * `trust` — does the operating system trust the signing certificate? On Windows
//!   this is `WinVerifyTrust` (chain, validity and timestamp; revocation is not
//!   checked). Other platforms have no Authenticode trust store, so trust is
//!   reported as not evaluated instead of being guessed.
//!
//! The signer walk mirrors `cert_fields` (same order, same certificate selection,
//! same nested-signature recursion) so the two result lists stay aligned.

#![cfg_attr(not(windows), forbid(unsafe_code))]

use std::path::Path;

use authenticode::{PeTrait, authenticode_digest};
use der::{Decode, Encode, SliceReader, Tagged};
use object::read::pe::{PeFile32, PeFile64};
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey;
use sha2::Digest;

const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_MD5: &str = "1.2.840.113549.2.5";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_NESTED_SIGNATURE: &str = "1.3.6.1.4.1.311.2.4.1";

/// Minimal `der` 0.8 mirror of `authenticode::SpcIndirectDataContent`.
///
/// `authenticode` 0.7 still decodes with `der` 0.7, while the CMS/X.509 stack
/// is on `der` 0.8. The encapsulated content is therefore decoded with this
/// local definition instead of mixing the two `der` generations.
#[derive(Clone, Debug, der::Sequence)]
struct SpcIndirectDataContent {
    _data: der::Any,
    message_digest: AuthenticodeDigestInfo,
}

#[derive(Clone, Debug, der::Sequence)]
struct AuthenticodeDigestInfo {
    digest_algorithm: x509_cert::spki::AlgorithmIdentifierOwned,
    digest: der::asn1::OctetString,
}

/// Result of the digest + signature check for one signer.
#[derive(Clone, Debug)]
pub struct SignatureReport {
    pub valid: bool,
    pub detail: Option<String>,
}

impl SignatureReport {
    fn ok() -> Self {
        Self {
            valid: true,
            detail: None,
        }
    }

    fn fail(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            detail: Some(reason.into()),
        }
    }

    pub fn text(&self) -> String {
        match &self.detail {
            Some(detail) => format!("invalid: {detail}"),
            None => "valid".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustStatus {
    Trusted,
    // Only a platform trust provider can report this, so it is unreachable on
    // platforms without one (the variant still has to exist for `text`).
    #[cfg_attr(not(windows), allow(dead_code))]
    Untrusted,
    Unknown,
}

/// Platform trust for the whole file, not for one signature.
#[derive(Clone, Debug)]
pub struct TrustReport {
    pub status: TrustStatus,
    pub source: &'static str,
    pub code: u32,
    pub reason: Option<&'static str>,
}

impl TrustReport {
    fn not_evaluated() -> Self {
        Self {
            status: TrustStatus::Unknown,
            source: "not-evaluated",
            code: 0,
            reason: None,
        }
    }

    #[cfg(windows)]
    fn from_hresult(code: u32) -> Self {
        let reason = match code {
            0 => None,
            0x800B0100 => Some("TRUST_E_NOSIGNATURE"),
            0x800B0101 => Some("CERT_E_EXPIRED"),
            0x800B0109 => Some("CERT_E_UNTRUSTEDROOT"),
            0x800B010A => Some("CERT_E_CHAINING"),
            0x800B010C => Some("CERT_E_REVOKED"),
            0x800B010F => Some("CERT_E_CN_NO_MATCH"),
            0x800B0110 => Some("CERT_E_WRONG_USAGE"),
            0x80096004 => Some("TRUST_E_CERT_SIGNATURE"),
            0x80096005 => Some("TRUST_E_TIME_STAMP"),
            0x80096010 => Some("TRUST_E_BAD_DIGEST"),
            _ => None,
        };
        Self {
            status: if code == 0 {
                TrustStatus::Trusted
            } else {
                TrustStatus::Untrusted
            },
            source: "windows-store",
            code,
            reason,
        }
    }

    pub fn text(&self) -> String {
        match self.status {
            TrustStatus::Trusted => format!(
                "trusted ({}, file-level, revocation not checked, chain cache-only)",
                self.source
            ),
            TrustStatus::Untrusted => {
                let mut text = format!(
                    "untrusted ({}, file-level, revocation not checked, chain cache-only, 0x{:08X}",
                    self.source, self.code
                );
                if let Some(reason) = self.reason {
                    text.push(' ');
                    text.push_str(reason);
                }
                text.push(')');
                text
            }
            TrustStatus::Unknown => "unknown (not evaluated on this platform)".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CertVerification {
    pub signature: SignatureReport,
    /// File-level trust. `WinVerifyTrust` evaluates the primary signature only, so
    /// nested signatures of a dual-signed file carry `None` instead of reusing it.
    pub trust: Option<TrustReport>,
}

/// One entry per signature that `cert_fields` also reports.
pub fn verify(content: &[u8], path: Option<&Path>) -> Vec<CertVerification> {
    let mut out = Vec::new();
    if let Ok(pe) = PeFile64::parse(content) {
        collect(&pe as &dyn PeTrait, &mut out);
    } else if let Ok(pe) = PeFile32::parse(content) {
        collect(&pe as &dyn PeTrait, &mut out);
    }
    if let Some(primary) = out.first_mut() {
        primary.trust = Some(trust_report(path));
    }
    out
}

fn trust_report(path: Option<&Path>) -> TrustReport {
    #[cfg(windows)]
    if let Some(path) = path {
        return win_trust::verify(path);
    }
    let _ = path;
    TrustReport::not_evaluated()
}

fn collect(pe: &dyn PeTrait, out: &mut Vec<CertVerification>) {
    // Same lenient walk as `cert_fields`: one bad entry does not drop the rest.
    let Ok(Some(range)) = pe.certificate_table_range() else {
        return;
    };
    let Some(table) = pe.data().get(range) else {
        return;
    };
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
            && let Some(signed) = parse_signed_data(&table[offset + 8..offset + length])
        {
            push_signers(pe, &signed, out, 0);
        }
        offset += (length + 7) & !7;
    }
}

fn parse_signed_data(blob: &[u8]) -> Option<cms::signed_data::SignedData> {
    let mut reader = SliceReader::new(blob).ok()?;
    let info = cms::content_info::ContentInfo::decode(&mut reader).ok()?;
    info.content
        .decode_as::<cms::signed_data::SignedData>()
        .ok()
}

fn push_signers(
    pe: &dyn PeTrait,
    signed: &cms::signed_data::SignedData,
    out: &mut Vec<CertVerification>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let certificates: Vec<&x509_cert::Certificate> = signed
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

    let indirect = signed
        .encap_content_info
        .econtent
        .as_ref()
        .and_then(|any| any.decode_as::<SpcIndirectDataContent>().ok());
    let econtent = signed
        .encap_content_info
        .econtent
        .as_ref()
        .map(|any| any.value());

    for signer in signed.signer_infos.0.iter() {
        // Skipping unmatched signers keeps this list aligned with `cert_fields`.
        let Some(cert) = find_cert(&certificates, &signer.sid) else {
            continue;
        };
        let signature = match (&indirect, econtent) {
            (Some(indirect), Some(econtent)) => verify_signer(pe, signer, cert, indirect, econtent),
            _ => SignatureReport::fail("missing encapsulated content"),
        };
        out.push(CertVerification {
            signature,
            trust: None,
        });
    }

    // The second signature of a dual-signed file is a nested PKCS#7 here.
    for signer in signed.signer_infos.0.iter() {
        let Some(attributes) = &signer.unsigned_attrs else {
            continue;
        };
        for attribute in attributes.iter() {
            if attribute.oid.to_string() != OID_NESTED_SIGNATURE {
                continue;
            }
            for value in attribute.values.iter() {
                if let Ok(content) = value.decode_as::<cms::content_info::ContentInfo>()
                    && let Ok(inner) = content.content.decode_as::<cms::signed_data::SignedData>()
                {
                    push_signers(pe, &inner, out, depth + 1);
                } else if let Ok(inner) = value.decode_as::<cms::signed_data::SignedData>() {
                    push_signers(pe, &inner, out, depth + 1);
                }
            }
        }
    }
}

fn find_cert<'a>(
    certificates: &[&'a x509_cert::Certificate],
    sid: &cms::signed_data::SignerIdentifier,
) -> Option<&'a x509_cert::Certificate> {
    let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(identifier) = sid else {
        // `cert_fields` only handles issuer+serial too; subject-key-identifier
        // signers are skipped on both sides to keep the lists aligned.
        return None;
    };
    certificates.iter().copied().find(|cert| {
        cert.tbs_certificate().serial_number() == &identifier.serial_number
            && names_equal(cert.tbs_certificate().issuer(), &identifier.issuer)
    })
}

fn names_equal(a: &x509_cert::name::Name, b: &x509_cert::name::Name) -> bool {
    match (a.to_der(), b.to_der()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn verify_signer(
    pe: &dyn PeTrait,
    signer: &cms::signed_data::SignerInfo,
    cert: &x509_cert::Certificate,
    indirect: &SpcIndirectDataContent,
    econtent: &[u8],
) -> SignatureReport {
    let digest_oid = signer.digest_alg.oid.to_string();

    let pe_oid = indirect.message_digest.digest_algorithm.oid.to_string();
    let computed = match digest_pe(pe, &pe_oid) {
        Ok(value) => value,
        Err(error) => return SignatureReport::fail(error),
    };
    if computed != indirect.message_digest.digest.as_bytes() {
        return SignatureReport::fail("digest mismatch");
    }

    let Some(attributes) = &signer.signed_attrs else {
        return SignatureReport::fail("missing signed attributes");
    };

    // Bind the signed attributes to the encapsulated content. Without this a
    // different `SpcIndirectDataContent` (with the digest of another file) could be
    // substituted while the signature over the attributes still checks out.
    let mut message_digest: Option<&[u8]> = None;
    for attribute in attributes.iter() {
        if attribute.oid.to_string() != OID_MESSAGE_DIGEST {
            continue;
        }
        if let Some(value) = attribute.values.get(0)
            && value.tag() == der::Tag::OctetString
        {
            message_digest = Some(value.value());
        }
    }
    let Some(message_digest) = message_digest else {
        return SignatureReport::fail("missing messageDigest attribute");
    };
    let computed = match digest_bytes(&digest_oid, econtent) {
        Ok(value) => value,
        Err(error) => return SignatureReport::fail(error),
    };
    if computed != message_digest {
        return SignatureReport::fail("messageDigest mismatch");
    }

    let Ok(spki) = cert.tbs_certificate().subject_public_key_info().to_der() else {
        return SignatureReport::fail("invalid subject public key info");
    };
    let Ok(public_key) = PublicKey::from_public_key_der(&spki) else {
        return SignatureReport::fail("unsupported public key algorithm");
    };
    let Ok(attributes_der) = attributes.to_der() else {
        return SignatureReport::fail("invalid signed attributes");
    };
    match verify_pkcs1(
        &digest_oid,
        &public_key,
        &attributes_der,
        signer.signature.as_bytes(),
    ) {
        Ok(()) => SignatureReport::ok(),
        Err(error) => SignatureReport::fail(error),
    }
}

fn digest_pe(pe: &dyn PeTrait, oid: &str) -> Result<Vec<u8>, String> {
    fn hash<D: Digest + sha2::digest::Update + Default>(
        pe: &dyn PeTrait,
    ) -> Result<Vec<u8>, String> {
        let mut hasher = D::default();
        authenticode_digest(pe, &mut hasher).map_err(|error| error.to_string())?;
        Ok(hasher.finalize().to_vec())
    }

    match oid {
        OID_SHA1 => hash::<sha1::Sha1>(pe),
        OID_SHA256 => hash::<sha2::Sha256>(pe),
        OID_SHA384 => hash::<sha2::Sha384>(pe),
        OID_SHA512 => hash::<sha2::Sha512>(pe),
        OID_MD5 => hash::<md5::Md5>(pe),
        other => Err(format!("unsupported digest algorithm {other}")),
    }
}

fn digest_bytes(oid: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    fn hash<D: Digest>(data: &[u8]) -> Vec<u8> {
        D::digest(data).to_vec()
    }

    match oid {
        OID_SHA1 => Ok(hash::<sha1::Sha1>(data)),
        OID_SHA256 => Ok(hash::<sha2::Sha256>(data)),
        OID_SHA384 => Ok(hash::<sha2::Sha384>(data)),
        OID_SHA512 => Ok(hash::<sha2::Sha512>(data)),
        OID_MD5 => Ok(hash::<md5::Md5>(data)),
        other => Err(format!("unsupported digest algorithm {other}")),
    }
}

fn verify_pkcs1(
    oid: &str,
    public_key: &PublicKey,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;

    let signature =
        Signature::try_from(signature).map_err(|error| format!("invalid signature: {error}"))?;
    macro_rules! check {
        ($digest:ty) => {
            VerifyingKey::<$digest>::new(public_key.clone())
                .verify(data, &signature)
                .map_err(|error| error.to_string())
        };
    }

    match oid {
        OID_SHA1 => check!(sha1::Sha1),
        OID_SHA256 => check!(sha2::Sha256),
        OID_SHA384 => check!(sha2::Sha384),
        OID_SHA512 => check!(sha2::Sha512),
        OID_MD5 => check!(md5::Md5),
        other => Err(format!("unsupported digest algorithm {other}")),
    }
}

#[cfg(windows)]
mod win_trust {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };

    use super::TrustReport;

    pub fn verify(path: &Path) -> TrustReport {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut() as *mut _,
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: null_mut(),
            pSIPClientData: null_mut(),
            dwUIChoice: WTD_UI_NONE,
            // Revocation is not checked and chain building must not touch the
            // network: analysis samples can embed arbitrary AIA URLs, and results
            // must stay deterministic offline.
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: null_mut(),
            pwszURLReference: null_mut(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: 0,
            pSignatureSettings: null_mut(),
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        // SAFETY: `file_info`, `data` and `action` outlive the call, and
        // `WinVerifyTrust` only reads the structures (the state handle it creates
        // is released by the `WTD_STATEACTION_CLOSE` call below).
        let code =
            unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: same buffers as above; this only releases the state handle.
        let _ =
            unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as *mut c_void) };

        TrustReport::from_hresult(code as u32)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// Fixtures live at the repository root, outside this crate.
    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/test_data")
            .join(name)
    }

    fn verify_fixture(name: &str) -> Vec<CertVerification> {
        let path = fixture(name);
        let content = std::fs::read(&path).expect("fixture is readable");
        verify(&content, Some(&path))
    }

    fn primary_trust(results: &[CertVerification]) -> &TrustReport {
        results[0]
            .trust
            .as_ref()
            .expect("the primary signature carries the file-level trust")
    }

    /// Flipping the first byte of the DOS stub changes the hashed image but not
    /// the PE headers, so the file still parses and only the digest is wrong.
    fn tampered(name: &str) -> (PathBuf, Vec<u8>) {
        let path = fixture(name);
        let mut content = std::fs::read(&path).expect("fixture is readable");
        content[0x40] ^= 0xFF;
        (path, content)
    }

    #[test]
    fn trusted_fixture_signature_is_valid() {
        let results = verify_fixture("java.exe_");
        assert_eq!(results.len(), 1);
        assert!(
            results[0].signature.valid,
            "{}",
            results[0].signature.text()
        );
    }

    #[test]
    fn self_signed_fixtures_signature_is_valid() {
        for name in ["Hello32.sys_", "Hello64.sys_"] {
            let results = verify_fixture(name);
            assert_eq!(results.len(), 1, "{name}");
            assert!(
                results[0].signature.valid,
                "{name}: {}",
                results[0].signature.text()
            );
        }
    }

    #[test]
    fn tampered_fixture_reports_digest_mismatch() {
        let (path, content) = tampered("java.exe_");
        let results = verify(&content, Some(&path));
        assert_eq!(results.len(), 1);
        assert!(!results[0].signature.valid);
        assert!(results[0].signature.text().contains("digest mismatch"));
    }

    /// `cert_fields` and the verification list are indexed together by the CLI;
    /// a mismatch shows the wrong signature next to a certificate.
    #[test]
    fn signer_count_matches_cert_fields() {
        for name in ["java.exe_", "Hello32.sys_", "Hello64.sys_"] {
            let path = fixture(name);
            let content = std::fs::read(&path).expect("fixture is readable");
            let certs = crate::cert::cert_fields(&content).expect("cert_fields succeeds");
            let count = certs.as_array().expect("array").len();
            assert_eq!(count, verify(&content, Some(&path)).len(), "{name}");
        }
    }

    #[test]
    fn trust_text_states_scope() {
        let trusted = TrustReport {
            status: TrustStatus::Trusted,
            source: "windows-store",
            code: 0,
            reason: None,
        };
        assert_eq!(
            trusted.text(),
            "trusted (windows-store, file-level, revocation not checked, chain cache-only)"
        );

        let untrusted = TrustReport {
            status: TrustStatus::Untrusted,
            source: "windows-store",
            code: 0x800B0109,
            reason: Some("CERT_E_UNTRUSTEDROOT"),
        };
        assert_eq!(
            untrusted.text(),
            "untrusted (windows-store, file-level, revocation not checked, chain cache-only, 0x800B0109 CERT_E_UNTRUSTEDROOT)"
        );

        assert_eq!(
            TrustReport::not_evaluated().text(),
            "unknown (not evaluated on this platform)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_trust_separates_trusted_and_self_signed() {
        let trusted = verify_fixture("java.exe_");
        assert_eq!(primary_trust(&trusted).status, TrustStatus::Trusted);

        // A self-signed sample must not look trusted even though its signature
        // is cryptographically valid.
        for name in ["Hello32.sys_", "Hello64.sys_"] {
            let results = verify_fixture(name);
            let trust = primary_trust(&results);
            assert_eq!(trust.status, TrustStatus::Untrusted, "{name}");
            assert_ne!(trust.code, 0, "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_trust_rejects_tampered_file() {
        // Trust is checked against the file on disk, so the tampered bytes have
        // to be a real file rather than a modified in-memory buffer.
        let (_, content) = tampered("java.exe_");
        let path = std::env::temp_dir().join(format!("xa-tampered-{}.exe", std::process::id()));
        std::fs::write(&path, &content).expect("temp file is writable");
        let results = verify(&content, Some(&path));
        let _ = std::fs::remove_file(&path);
        assert_eq!(primary_trust(&results).status, TrustStatus::Untrusted);
    }

    #[cfg(not(windows))]
    #[test]
    fn trust_is_not_evaluated_off_windows() {
        let results = verify_fixture("java.exe_");
        let trust = primary_trust(&results);
        assert_eq!(trust.status, TrustStatus::Unknown);
        assert!(trust.text().contains("not evaluated"));
    }

    /// Dual-signed files are not part of the fixture set (copyrighted system
    /// binaries); reuse a copy that ships with Windows. Some Windows images only
    /// ship single-signed builds, so try a few well-known candidates and skip when
    /// none of them is dual-signed.
    #[test]
    fn nested_signatures_are_verified_separately() {
        let candidates = [
            r"C:\Windows\System32\ApplicationFrameHost.exe",
            r"C:\Windows\System32\dllhost.exe",
            r"C:\Windows\System32\taskmgr.exe",
        ];
        let sample = candidates.iter().find_map(|name| {
            let path = Path::new(name);
            let content = std::fs::read(path).ok()?;
            let fields = crate::cert::cert_fields(&content).expect("cert_fields succeeds");
            let count = fields.as_array().map_or(0, Vec::len);
            (count >= 2).then_some((path, content, count))
        });
        let Some((path, content, expected)) = sample else {
            return;
        };
        let results = verify(&content, Some(path));
        assert_eq!(results.len(), expected, "{path:?}");
        for result in &results {
            assert!(result.signature.valid, "{}", result.signature.text());
        }
        // File-level trust belongs to the primary signature only.
        assert!(results[0].trust.is_some());
        assert!(results[1..].iter().all(|result| result.trust.is_none()));
    }
}
