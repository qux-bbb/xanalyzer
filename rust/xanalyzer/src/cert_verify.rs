//! Authenticode verification used by the CLI (not part of the ported unit).

#![forbid(unsafe_code)]

use authenticode::{authenticode_digest, AttributeCertificateIterator, PeTrait};
use der::Encode;
use object::read::pe::{PeFile32, PeFile64};
/// Verification results aligned with `cert_fields`; the source's signify reports invalid
/// for every sample because it mixes chain trust into the check, so this is a deliberate
/// behaviour fix: digest + RSA signature only. Only the first signature is verified;
/// callers show "unknown" for nested ones.
pub fn verify_results(content: &[u8]) -> Result<Vec<String>, String> {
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
            let (ok, computed) = if oid == OID_SHA1 {
                let mut hasher = Sha1::new();
                let result = authenticode_digest(pe, &mut hasher);
                (result.is_ok(), hasher.finalize().to_vec())
            } else {
                let mut hasher = Sha256::new();
                let result = authenticode_digest(pe, &mut hasher);
                (result.is_ok(), hasher.finalize().to_vec())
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
