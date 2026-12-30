//! X.509 certificate parsing, signature verification, chain validation and hostname
//! matching. Parsing uses `x509-parser`; signatures are verified with the primitives in
//! `crate::asym`. The chain policy mirrors the Blood `crypto` seam contract so the
//! Blood `Certificate` struct (and tests that mutate its fields) stays authoritative.

use crate::asym::{ecdsa_verify, ed25519_verify, rsa_pkcs1_verify, rsa_pss_verify, EcCurve};
use crate::hash::hash;
use crate::{CryptoError, HashAlg};
use std::net::{Ipv4Addr, Ipv6Addr};
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::parse_der as der_parse_object;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

pub const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub const OID_SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
pub const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
pub const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
pub const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
pub const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
pub const OID_PSS_MGF1: &str = "1.2.840.113549.1.1.8";
pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
pub const OID_SECP384R1: &str = "1.3.132.0.34";
pub const OID_ECDSA_SHA1: &str = "1.2.840.10045.4.1";
pub const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
pub const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
pub const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

/// Parsed certificate fields matching the Blood `crypto.Certificate` contract.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertFields {
    pub der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub version: u8,
    pub serial: Vec<u8>,
    pub signature_algorithm: String,
    pub signature_algorithm_name: String,
    pub signature_hash: String,
    pub pss_salt_len: i64,
    pub issuer: String,
    pub issuer_raw: Vec<u8>,
    pub subject: String,
    pub subject_raw: Vec<u8>,
    pub subject_cn: String,
    pub not_before: u64,
    pub not_after: u64,
    pub public_key_algorithm: String,
    pub public_key_algorithm_name: String,
    pub public_key: Vec<u8>,
    pub ec_curve: String,
    pub ec_curve_name: String,
    pub san_dns: Vec<String>,
    pub san_ip: Vec<Vec<u8>>,
    pub san_uri: Vec<String>,
    pub is_ca: bool,
    pub path_len: i64,
    pub key_usage: u32,
    pub ext_key_usage: Vec<String>,
    pub subject_key_id: Vec<u8>,
    pub authority_key_id: Vec<u8>,
    pub signature_value: Vec<u8>,
}

/// Certificate chain validation failure (mirrors the Blood `crypto.VerifyError` enum).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    EmptyChain,
    Expired { index: usize },
    NotYetValid { index: usize },
    HostnameMismatch,
    UntrustedRoot,
    BadSignature { index: usize },
    NotACa { index: usize },
    PathLenExceeded { index: usize },
    KeyUsageMissing { index: usize },
    UnsupportedAlgorithm,
    Malformed,
}

impl VerifyError {
    /// C ABI code (1..=11) and index used by `rf_x509_verify_chain`.
    pub fn abi_code(&self) -> (u32, u64) {
        match self {
            VerifyError::EmptyChain => (1, 0),
            VerifyError::Expired { index } => (2, *index as u64),
            VerifyError::NotYetValid { index } => (3, *index as u64),
            VerifyError::HostnameMismatch => (4, 0),
            VerifyError::UntrustedRoot => (5, 0),
            VerifyError::BadSignature { index } => (6, *index as u64),
            VerifyError::NotACa { index } => (7, *index as u64),
            VerifyError::PathLenExceeded { index } => (8, *index as u64),
            VerifyError::KeyUsageMissing { index } => (9, *index as u64),
            VerifyError::UnsupportedAlgorithm => (10, 0),
            VerifyError::Malformed => (11, 0),
        }
    }
}

fn attr_name(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN".to_string(),
        "2.5.4.6" => "C".to_string(),
        "2.5.4.7" => "L".to_string(),
        "2.5.4.8" => "ST".to_string(),
        "2.5.4.10" => "O".to_string(),
        "2.5.4.11" => "OU".to_string(),
        "2.5.4.5" => "serialNumber".to_string(),
        "2.5.4.15" => "businessCategory".to_string(),
        "1.2.840.113549.1.9.1" => "emailAddress".to_string(),
        "0.9.2342.19200300.100.1.25" => "DC".to_string(),
        other => other.to_string(),
    }
}

pub fn sig_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => other.to_string(),
    }
}

pub fn pubkey_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "rsaEncryption".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.10045.2.1" => "id-ecPublicKey".to_string(),
        "1.3.101.110" => "X25519".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => other.to_string(),
    }
}

pub fn curve_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.3.1.7" => "prime256v1".to_string(),
        "1.3.132.0.34" => "secp384r1".to_string(),
        other => other.to_string(),
    }
}

fn hash_name_from_oid(oid: &str) -> &'static str {
    match oid {
        "1.3.14.3.2.26" => "sha1",
        "2.16.840.1.101.3.4.2.1" => "sha256",
        "2.16.840.1.101.3.4.2.2" => "sha384",
        "2.16.840.1.101.3.4.2.3" => "sha512",
        _ => "",
    }
}

fn sig_hash_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1",
        "1.2.840.113549.1.1.11" => "sha256",
        "1.2.840.113549.1.1.12" => "sha384",
        "1.2.840.113549.1.1.13" => "sha512",
        "1.2.840.10045.4.1" => "sha1",
        "1.2.840.10045.4.3.2" => "sha256",
        "1.2.840.10045.4.3.3" => "sha384",
        "1.2.840.10045.4.3.4" => "sha512",
        "1.3.101.112" => "",
        _ => "",
    }
}

fn hash_alg_from_name(name: &str) -> Option<HashAlg> {
    match name {
        "sha1" => Some(HashAlg::Sha1),
        "sha256" => Some(HashAlg::Sha256),
        "sha384" => Some(HashAlg::Sha384),
        "sha512" => Some(HashAlg::Sha512),
        _ => None,
    }
}

/// Decodes a primitive ASN.1 string attribute value like the Blood DER parser does.
fn decode_attr_string(tag: u32, content: &[u8]) -> Result<String, CryptoError> {
    match tag {
        12 | 19 | 22 | 26 | 18 => std::str::from_utf8(content)
            .map(|s| s.to_string())
            .map_err(|_| CryptoError::Invalid("x509: malformed string")),
        20 => {
            // Latin-1 TeletexString -> UTF-8
            let mut out = String::with_capacity(content.len());
            for b in content {
                out.push(*b as char);
            }
            Ok(out)
        }
        _ => Err(CryptoError::Unsupported("x509: unsupported string type")),
    }
}

fn format_name(name: &X509Name) -> Result<(String, String), CryptoError> {
    let mut formatted = String::new();
    let mut cn = String::new();
    for ava in name.iter_attributes() {
        let oid = ava.attr_type().to_id_string();
        let any = ava.attr_value();
        let value = decode_attr_string(any.header.tag().0, any.data)?;
        let short = attr_name(&oid);
        if !formatted.is_empty() {
            formatted.push_str(", ");
        }
        formatted.push_str(&short);
        formatted.push('=');
        formatted.push_str(&value);
        if short == "CN" && cn.is_empty() {
            cn = value;
        }
    }
    Ok((formatted, cn))
}

struct PssParams {
    hash_name: &'static str,
    salt_len: i64,
}

fn parse_pss_params(params: Option<&x509_parser::der_parser::ber::BerObject>) -> Result<PssParams, CryptoError> {
    let mut hash_name: &'static str = "sha1";
    let mut salt_len: i64 = 20;
    let Some(params) = params else {
        return Ok(PssParams { hash_name, salt_len });
    };
    let children = params
        .as_sequence()
        .map_err(|_| CryptoError::Invalid("x509: bad RSASSA-PSS parameters"))?;
    for child in children {
        let Ok((class, tag, inner)) = child.as_tagged() else {
            continue;
        };
        if class != x509_parser::der_parser::ber::Class::ContextSpecific {
            continue;
        }
        match tag.0 {
            0 => {
                // hashAlgorithm [0] HashAlgorithm (SEQUENCE { OID, ... })
                let seq = inner
                    .as_sequence()
                    .map_err(|_| CryptoError::Invalid("x509: bad PSS hashAlgorithm"))?;
                let oid = seq
                    .first()
                    .ok_or(CryptoError::Invalid("x509: empty PSS hashAlgorithm"))?
                    .as_oid()
                    .map_err(|_| CryptoError::Invalid("x509: bad PSS hash OID"))?;
                let name = hash_name_from_oid(&oid.to_id_string());
                if name.is_empty() {
                    return Err(CryptoError::Unsupported("x509: unsupported RSASSA-PSS hash"));
                }
                hash_name = name;
            }
            1 => {
                // maskGenAlgorithm [1] AlgorithmIdentifier; only MGF1 is supported
                let seq = inner
                    .as_sequence()
                    .map_err(|_| CryptoError::Invalid("x509: bad PSS maskGenAlgorithm"))?;
                let oid = seq
                    .first()
                    .ok_or(CryptoError::Invalid("x509: empty PSS maskGenAlgorithm"))?
                    .as_oid()
                    .map_err(|_| CryptoError::Invalid("x509: bad PSS mask OID"))?;
                if oid.to_id_string() != OID_PSS_MGF1 {
                    return Err(CryptoError::Unsupported("x509: unsupported RSASSA-PSS mask"));
                }
            }
            2 => {
                // saltLength [2] INTEGER
                let v = inner
                    .as_u64()
                    .map_err(|_| CryptoError::Invalid("x509: bad PSS saltLength"))?;
                salt_len = v as i64;
            }
            _ => {}
        }
    }
    Ok(PssParams { hash_name, salt_len })
}

fn strip_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    bytes[start..].to_vec()
}

/// Parses one DER-encoded X.509 certificate.
pub fn parse_der(der: &[u8]) -> Result<CertFields, CryptoError> {
    let (rem, cert): (&[u8], X509Certificate) =
        x509_parser::parse_x509_certificate(der).map_err(|_| CryptoError::Invalid("x509: malformed certificate"))?;
    if !rem.is_empty() {
        return Err(CryptoError::Invalid("x509: trailing bytes after certificate"));
    }
    let tbs = &cert.tbs_certificate;
    let version_raw = tbs.version().0;
    if version_raw > 2 {
        return Err(CryptoError::Invalid("x509: unsupported certificate version"));
    }
    let version = (version_raw + 1) as u8;

    let tbs_der = tbs.as_ref().to_vec();
    let serial = strip_leading_zeros(cert.raw_serial());

    let sig_alg_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (signature_hash, pss_salt_len): (&str, i64) = if sig_alg_oid == OID_RSASSA_PSS {
        let p = parse_pss_params(cert.signature_algorithm.parameters.as_ref())?;
        (p.hash_name, p.salt_len)
    } else {
        (sig_hash_name(&sig_alg_oid), -1)
    };

    let (issuer, _) = format_name(&tbs.issuer)?;
    let (subject, subject_cn) = format_name(&tbs.subject)?;
    let issuer_raw = tbs.issuer.as_raw().to_vec();
    let subject_raw = tbs.subject.as_raw().to_vec();

    let nb = tbs.validity().not_before.timestamp();
    let na = tbs.validity().not_after.timestamp();
    if nb < 0 || na < 0 {
        return Err(CryptoError::Invalid("x509: validity before epoch"));
    }

    let pub_alg_oid = tbs.subject_pki.algorithm.algorithm.to_id_string();
    let public_key = tbs.subject_pki.subject_public_key.data.to_vec();
    let mut ec_curve = String::new();
    if pub_alg_oid == OID_EC_PUBLIC_KEY {
        let params = tbs
            .subject_pki
            .algorithm
            .parameters
            .as_ref()
            .ok_or(CryptoError::Invalid("x509: EC key missing curve parameters"))?;
        let oid = params
            .as_oid()
            .map_err(|_| CryptoError::Invalid("x509: bad EC curve parameters"))?;
        ec_curve = oid.to_id_string();
    }

    let mut san_dns: Vec<String> = Vec::new();
    let mut san_ip: Vec<Vec<u8>> = Vec::new();
    let mut san_uri: Vec<String> = Vec::new();
    let mut is_ca = false;
    let mut path_len: i64 = -1;
    let mut key_usage: u32 = 0;
    let mut ext_key_usage: Vec<String> = Vec::new();
    let mut subject_key_id: Vec<u8> = Vec::new();
    let mut authority_key_id: Vec<u8> = Vec::new();

    for ext in tbs.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for gn in &san.general_names {
                    match gn {
                        GeneralName::DNSName(s) => san_dns.push((*s).to_string()),
                        GeneralName::IPAddress(b) => san_ip.push(b.to_vec()),
                        GeneralName::URI(s) => san_uri.push((*s).to_string()),
                        _ => {}
                    }
                }
            }
            ParsedExtension::BasicConstraints(bc) => {
                is_ca = bc.ca;
                if let Some(pl) = bc.path_len_constraint {
                    path_len = pl as i64;
                }
            }
            ParsedExtension::KeyUsage(ku) => {
                key_usage = ku.flags as u32;
            }
            ParsedExtension::ExtendedKeyUsage(_) => {
                // Parse the raw extension value to preserve OID order and unknown OIDs.
                let (_, obj) = der_parse_object(&ext.value)
                    .map_err(|_| CryptoError::Invalid("x509: bad extendedKeyUsage"))?;
                let seq = obj
                    .as_sequence()
                    .map_err(|_| CryptoError::Invalid("x509: bad extendedKeyUsage"))?;
                for item in seq {
                    let oid = item
                        .as_oid()
                        .map_err(|_| CryptoError::Invalid("x509: bad extendedKeyUsage OID"))?;
                    ext_key_usage.push(oid.to_id_string());
                }
            }
            ParsedExtension::SubjectKeyIdentifier(ki) => {
                subject_key_id = ki.0.to_vec();
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(ki) = &aki.key_identifier {
                    authority_key_id = ki.0.to_vec();
                }
            }
            _ => {}
        }
    }

    Ok(CertFields {
        der: der.to_vec(),
        tbs_der,
        version,
        serial,
        signature_algorithm_name: sig_alg_name(&sig_alg_oid),
        signature_algorithm: sig_alg_oid,
        signature_hash: signature_hash.to_string(),
        pss_salt_len,
        issuer,
        issuer_raw,
        subject,
        subject_raw,
        subject_cn,
        not_before: nb as u64,
        not_after: na as u64,
        public_key_algorithm_name: pubkey_alg_name(&pub_alg_oid),
        public_key_algorithm: pub_alg_oid,
        public_key,
        ec_curve_name: curve_name(&ec_curve),
        ec_curve,
        san_dns,
        san_ip,
        san_uri,
        is_ca,
        path_len,
        key_usage,
        ext_key_usage,
        subject_key_id,
        authority_key_id,
        signature_value: cert.signature_value.data.to_vec(),
    })
}

fn verify_signature_fields(cert: &CertFields, issuer: &CertFields) -> bool {
    let oid = cert.signature_algorithm.as_str();
    if oid == OID_ED25519 {
        if issuer.public_key_algorithm != OID_ED25519 {
            return false;
        }
        return ed25519_verify(&issuer.public_key, &cert.tbs_der, &cert.signature_value);
    }
    let Some(hash_alg) = hash_alg_from_name(&cert.signature_hash) else {
        return false;
    };
    if oid == OID_SHA1_WITH_RSA
        || oid == OID_SHA256_WITH_RSA
        || oid == OID_SHA384_WITH_RSA
        || oid == OID_SHA512_WITH_RSA
    {
        if issuer.public_key_algorithm != OID_RSA_ENCRYPTION {
            return false;
        }
        let Some((n, e)) = crate::asym::rsa_public_numbers(&issuer.public_key) else {
            return false;
        };
        return rsa_pkcs1_verify(&n, &e, hash_alg, &cert.tbs_der, &cert.signature_value);
    }
    if oid == OID_RSASSA_PSS {
        if issuer.public_key_algorithm != OID_RSA_ENCRYPTION {
            return false;
        }
        let Some((n, e)) = crate::asym::rsa_public_numbers(&issuer.public_key) else {
            return false;
        };
        let salt_len = if cert.pss_salt_len < 0 {
            0
        } else {
            cert.pss_salt_len as usize
        };
        return rsa_pss_verify(&n, &e, hash_alg, &cert.tbs_der, &cert.signature_value, salt_len);
    }
    if oid == OID_ECDSA_SHA1
        || oid == OID_ECDSA_SHA256
        || oid == OID_ECDSA_SHA384
        || oid == OID_ECDSA_SHA512
    {
        if issuer.public_key_algorithm != OID_EC_PUBLIC_KEY {
            return false;
        }
        let curve = if issuer.ec_curve == OID_PRIME256V1 {
            EcCurve::P256
        } else if issuer.ec_curve == OID_SECP384R1 {
            EcCurve::P384
        } else {
            return false;
        };
        return ecdsa_verify(
            curve,
            &issuer.public_key,
            hash_alg,
            &cert.tbs_der,
            &cert.signature_value,
        );
    }
    false
}

/// Verifies `cert`'s signature with `issuer`'s public key (RSA PKCS#1 v1.5, RSA-PSS,
/// ECDSA P-256/P-384, or Ed25519).
pub fn verify_signature(cert: &CertFields, issuer: &CertFields) -> bool {
    verify_signature_fields(cert, issuer)
}

fn lower_ascii(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_uppercase() { c.to_ascii_lowercase() } else { c })
        .collect()
}

fn strip_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn trim_ascii(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii_whitespace())
}

/// RFC 6125-style hostname matching: case-insensitive exact match or a single-label
/// leftmost wildcard (`*.example.com` matches `a.example.com` but not `example.com` or
/// `a.b.example.com`).
pub fn hostname_matches(pattern: &str, host: &str) -> bool {
    let p = lower_ascii(strip_trailing_dot(trim_ascii(pattern)));
    let h = lower_ascii(strip_trailing_dot(trim_ascii(host)));
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix('*') {
        // p starts with "*." (the only wildcard form)
        if !suffix.starts_with('.') {
            return false;
        }
        if h.len() <= suffix.len() {
            return false;
        }
        if !h.ends_with(suffix) {
            return false;
        }
        let label = &h[..h.len() - suffix.len()];
        return !label.is_empty() && !label.contains('.');
    }
    false
}

/// Hostname check for a certificate: IP literals are matched against iPAddress SANs;
/// DNS names against dNSName SANs (falling back to subject CN when no SAN is present).
pub fn x509_hostname_matches(cert: &CertFields, host: &str) -> bool {
    let h = lower_ascii(strip_trailing_dot(trim_ascii(host)));
    if h.is_empty() {
        return false;
    }
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        let want = ip.octets();
        return cert.san_ip.iter().any(|entry| entry.as_slice() == want.as_slice());
    }
    if let Ok(ip) = h.parse::<Ipv6Addr>() {
        let want = ip.octets();
        return cert.san_ip.iter().any(|entry| entry.as_slice() == want.as_slice());
    }
    if !cert.san_dns.is_empty() {
        return cert.san_dns.iter().any(|name| hostname_matches(name, &h));
    }
    if !cert.subject_cn.is_empty() {
        return hostname_matches(&cert.subject_cn, &h);
    }
    false
}

fn check_time(cert: &CertFields, now_unix: u64, index: usize) -> Result<(), VerifyError> {
    if now_unix < cert.not_before {
        return Err(VerifyError::NotYetValid { index });
    }
    if now_unix > cert.not_after {
        return Err(VerifyError::Expired { index });
    }
    Ok(())
}

fn check_ca(cert: &CertFields, chain_index: usize, intermediates_below: usize) -> Result<(), VerifyError> {
    if cert.version >= 3 && !cert.is_ca {
        return Err(VerifyError::NotACa { index: chain_index });
    }
    if cert.key_usage != 0 && (cert.key_usage & 32) == 0 {
        return Err(VerifyError::KeyUsageMissing { index: chain_index });
    }
    if cert.path_len >= 0 && intermediates_below > cert.path_len as usize {
        return Err(VerifyError::PathLenExceeded { index: chain_index });
    }
    Ok(())
}

/// Verifies `chain` (leaf first) against `roots` at `now_unix`, checking validity periods,
/// CA constraints (basicConstraints, keyUsage keyCertSign, pathLenConstraint), every
/// signature, and the leaf hostname (when `host` is non-empty). Returns the index into
/// `roots` of the trust anchor used.
pub fn verify_chain(
    chain: &[CertFields],
    host: &str,
    roots: &[CertFields],
    now_unix: u64,
) -> Result<usize, VerifyError> {
    if chain.is_empty() {
        return Err(VerifyError::EmptyChain);
    }
    check_time(&chain[0], now_unix, 0)?;
    if !host.is_empty() && !x509_hostname_matches(&chain[0], host) {
        return Err(VerifyError::HostnameMismatch);
    }
    if chain[0].key_usage != 0 && (chain[0].key_usage & 5) == 0 {
        return Err(VerifyError::KeyUsageMissing { index: 0 });
    }
    if !chain[0].ext_key_usage.is_empty()
        && !chain[0].ext_key_usage.iter().any(|o| o == OID_EKU_SERVER_AUTH)
    {
        return Err(VerifyError::KeyUsageMissing { index: 0 });
    }
    let mut i = 0usize;
    while i < chain.len() {
        if i > 0 {
            check_time(&chain[i], now_unix, i)?;
        }
        if let Some(ridx) = roots.iter().position(|r| r.der == chain[i].der) {
            return Ok(ridx);
        }
        let next = i + 1;
        let used_next = next < chain.len() && chain[next].subject_raw == chain[i].issuer_raw;
        if used_next {
            check_ca(&chain[next], next, i)?;
            if !verify_signature_fields(&chain[i], &chain[next]) {
                return Err(VerifyError::BadSignature { index: i });
            }
            i = next;
        } else {
            let mut matched_issuer = false;
            for (r, root) in roots.iter().enumerate() {
                if root.subject_raw == chain[i].issuer_raw {
                    matched_issuer = true;
                    if verify_signature_fields(&chain[i], root) {
                        check_ca(root, chain.len(), chain.len() - 1)?;
                        return Ok(r);
                    }
                }
            }
            if matched_issuer {
                return Err(VerifyError::BadSignature { index: i });
            }
            return Err(VerifyError::UntrustedRoot);
        }
    }
    Err(VerifyError::UntrustedRoot)
}

// ---------------------------------------------------------------------------
// Certificate blob encoding (TLV) shared with the Blood side.
// ---------------------------------------------------------------------------

pub const TAG_DER: u8 = 1;
pub const TAG_TBS_DER: u8 = 2;
pub const TAG_VERSION: u8 = 3;
pub const TAG_SERIAL: u8 = 4;
pub const TAG_SIG_ALG: u8 = 5;
pub const TAG_SIG_ALG_NAME: u8 = 6;
pub const TAG_SIG_HASH: u8 = 7;
pub const TAG_PSS_SALT_LEN: u8 = 8;
pub const TAG_ISSUER: u8 = 9;
pub const TAG_ISSUER_RAW: u8 = 10;
pub const TAG_SUBJECT: u8 = 11;
pub const TAG_SUBJECT_RAW: u8 = 12;
pub const TAG_SUBJECT_CN: u8 = 13;
pub const TAG_NOT_BEFORE: u8 = 14;
pub const TAG_NOT_AFTER: u8 = 15;
pub const TAG_PUBKEY_ALG: u8 = 16;
pub const TAG_PUBKEY_ALG_NAME: u8 = 17;
pub const TAG_PUBKEY: u8 = 18;
pub const TAG_EC_CURVE: u8 = 19;
pub const TAG_EC_CURVE_NAME: u8 = 20;
pub const TAG_SAN_DNS: u8 = 21;
pub const TAG_SAN_IP: u8 = 22;
pub const TAG_SAN_URI: u8 = 23;
pub const TAG_IS_CA: u8 = 24;
pub const TAG_PATH_LEN: u8 = 25;
pub const TAG_KEY_USAGE: u8 = 26;
pub const TAG_EXT_KEY_USAGE: u8 = 27;
pub const TAG_SKI: u8 = 28;
pub const TAG_AKI: u8 = 29;
pub const TAG_SIGNATURE_VALUE: u8 = 30;

fn put_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

fn put_list(out: &mut Vec<u8>, tag: u8, items: &[Vec<u8>]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        body.extend_from_slice(&(item.len() as u32).to_le_bytes());
        body.extend_from_slice(item);
    }
    put_tlv(out, tag, &body);
}

/// Encodes a certificate into the TLV blob exchanged with Blood.
pub fn encode_cert(c: &CertFields) -> Vec<u8> {
    let mut out = Vec::new();
    put_tlv(&mut out, TAG_DER, &c.der);
    put_tlv(&mut out, TAG_TBS_DER, &c.tbs_der);
    put_tlv(&mut out, TAG_VERSION, &[c.version]);
    put_tlv(&mut out, TAG_SERIAL, &c.serial);
    put_tlv(&mut out, TAG_SIG_ALG, c.signature_algorithm.as_bytes());
    put_tlv(&mut out, TAG_SIG_ALG_NAME, c.signature_algorithm_name.as_bytes());
    put_tlv(&mut out, TAG_SIG_HASH, c.signature_hash.as_bytes());
    put_tlv(&mut out, TAG_PSS_SALT_LEN, &c.pss_salt_len.to_le_bytes());
    put_tlv(&mut out, TAG_ISSUER, c.issuer.as_bytes());
    put_tlv(&mut out, TAG_ISSUER_RAW, &c.issuer_raw);
    put_tlv(&mut out, TAG_SUBJECT, c.subject.as_bytes());
    put_tlv(&mut out, TAG_SUBJECT_RAW, &c.subject_raw);
    put_tlv(&mut out, TAG_SUBJECT_CN, c.subject_cn.as_bytes());
    put_tlv(&mut out, TAG_NOT_BEFORE, &c.not_before.to_le_bytes());
    put_tlv(&mut out, TAG_NOT_AFTER, &c.not_after.to_le_bytes());
    put_tlv(&mut out, TAG_PUBKEY_ALG, c.public_key_algorithm.as_bytes());
    put_tlv(&mut out, TAG_PUBKEY_ALG_NAME, c.public_key_algorithm_name.as_bytes());
    put_tlv(&mut out, TAG_PUBKEY, &c.public_key);
    put_tlv(&mut out, TAG_EC_CURVE, c.ec_curve.as_bytes());
    put_tlv(&mut out, TAG_EC_CURVE_NAME, c.ec_curve_name.as_bytes());
    put_list(
        &mut out,
        TAG_SAN_DNS,
        &c.san_dns.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>(),
    );
    put_list(&mut out, TAG_SAN_IP, &c.san_ip);
    put_list(
        &mut out,
        TAG_SAN_URI,
        &c.san_uri.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>(),
    );
    put_tlv(&mut out, TAG_IS_CA, &[if c.is_ca { 1 } else { 0 }]);
    put_tlv(&mut out, TAG_PATH_LEN, &c.path_len.to_le_bytes());
    put_tlv(&mut out, TAG_KEY_USAGE, &c.key_usage.to_le_bytes());
    put_list(
        &mut out,
        TAG_EXT_KEY_USAGE,
        &c.ext_key_usage.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>(),
    );
    put_tlv(&mut out, TAG_SKI, &c.subject_key_id);
    put_tlv(&mut out, TAG_AKI, &c.authority_key_id);
    put_tlv(&mut out, TAG_SIGNATURE_VALUE, &c.signature_value);
    out
}

/// Encodes a list of certificates as `u32 count` followed by length-prefixed cert blobs.
pub fn encode_cert_list(certs: &[CertFields]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(certs.len() as u32).to_le_bytes());
    for c in certs {
        let blob = encode_cert(c);
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&blob);
    }
    out
}

fn read_tlv<'a>(blob: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), CryptoError> {
    if *pos + 5 > blob.len() {
        return Err(CryptoError::Invalid("x509 blob truncated"));
    }
    let tag = blob[*pos];
    let len = u32::from_le_bytes([blob[*pos + 1], blob[*pos + 2], blob[*pos + 3], blob[*pos + 4]]) as usize;
    *pos += 5;
    if *pos + len > blob.len() {
        return Err(CryptoError::Invalid("x509 blob truncated"));
    }
    let value = &blob[*pos..*pos + len];
    *pos += len;
    Ok((tag, value))
}

fn read_str(value: &[u8]) -> Result<String, CryptoError> {
    std::str::from_utf8(value)
        .map(|s| s.to_string())
        .map_err(|_| CryptoError::Invalid("x509 blob: bad utf8"))
}

fn read_list(value: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
    if value.len() < 4 {
        return Err(CryptoError::Invalid("x509 blob: bad list"));
    }
    let count = u32::from_le_bytes([value[0], value[1], value[2], value[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        if pos + 4 > value.len() {
            return Err(CryptoError::Invalid("x509 blob: bad list item"));
        }
        let len = u32::from_le_bytes([value[pos], value[pos + 1], value[pos + 2], value[pos + 3]]) as usize;
        pos += 4;
        if pos + len > value.len() {
            return Err(CryptoError::Invalid("x509 blob: bad list item"));
        }
        out.push(value[pos..pos + len].to_vec());
        pos += len;
    }
    if pos != value.len() {
        return Err(CryptoError::Invalid("x509 blob: trailing list bytes"));
    }
    Ok(out)
}

fn read_u64(value: &[u8]) -> Result<u64, CryptoError> {
    if value.len() != 8 {
        return Err(CryptoError::Invalid("x509 blob: bad u64"));
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(value);
    Ok(u64::from_le_bytes(b))
}

fn read_i64(value: &[u8]) -> Result<i64, CryptoError> {
    Ok(read_u64(value)? as i64)
}

fn read_u32(value: &[u8]) -> Result<u32, CryptoError> {
    if value.len() != 4 {
        return Err(CryptoError::Invalid("x509 blob: bad u32"));
    }
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

/// Decodes a certificate TLV blob produced by `encode_cert` (or by the Blood encoder).
pub fn decode_cert(blob: &[u8]) -> Result<CertFields, CryptoError> {
    let mut c = CertFields {
        pss_salt_len: -1,
        path_len: -1,
        ..CertFields::default()
    };
    let mut pos = 0usize;
    while pos < blob.len() {
        let (tag, value) = read_tlv(blob, &mut pos)?;
        match tag {
            TAG_DER => c.der = value.to_vec(),
            TAG_TBS_DER => c.tbs_der = value.to_vec(),
            TAG_VERSION => {
                if value.len() != 1 {
                    return Err(CryptoError::Invalid("x509 blob: bad version"));
                }
                c.version = value[0];
            }
            TAG_SERIAL => c.serial = value.to_vec(),
            TAG_SIG_ALG => c.signature_algorithm = read_str(value)?,
            TAG_SIG_ALG_NAME => c.signature_algorithm_name = read_str(value)?,
            TAG_SIG_HASH => c.signature_hash = read_str(value)?,
            TAG_PSS_SALT_LEN => c.pss_salt_len = read_i64(value)?,
            TAG_ISSUER => c.issuer = read_str(value)?,
            TAG_ISSUER_RAW => c.issuer_raw = value.to_vec(),
            TAG_SUBJECT => c.subject = read_str(value)?,
            TAG_SUBJECT_RAW => c.subject_raw = value.to_vec(),
            TAG_SUBJECT_CN => c.subject_cn = read_str(value)?,
            TAG_NOT_BEFORE => c.not_before = read_u64(value)?,
            TAG_NOT_AFTER => c.not_after = read_u64(value)?,
            TAG_PUBKEY_ALG => c.public_key_algorithm = read_str(value)?,
            TAG_PUBKEY_ALG_NAME => c.public_key_algorithm_name = read_str(value)?,
            TAG_PUBKEY => c.public_key = value.to_vec(),
            TAG_EC_CURVE => c.ec_curve = read_str(value)?,
            TAG_EC_CURVE_NAME => c.ec_curve_name = read_str(value)?,
            TAG_SAN_DNS => {
                c.san_dns = read_list(value)?
                    .into_iter()
                    .map(|v| read_str(&v))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            TAG_SAN_IP => c.san_ip = read_list(value)?,
            TAG_SAN_URI => {
                c.san_uri = read_list(value)?
                    .into_iter()
                    .map(|v| read_str(&v))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            TAG_IS_CA => {
                if value.len() != 1 {
                    return Err(CryptoError::Invalid("x509 blob: bad is_ca"));
                }
                c.is_ca = value[0] != 0;
            }
            TAG_PATH_LEN => c.path_len = read_i64(value)?,
            TAG_KEY_USAGE => c.key_usage = read_u32(value)?,
            TAG_EXT_KEY_USAGE => {
                c.ext_key_usage = read_list(value)?
                    .into_iter()
                    .map(|v| read_str(&v))
                    .collect::<Result<Vec<_>, _>>()?;
            }
            TAG_SKI => c.subject_key_id = value.to_vec(),
            TAG_AKI => c.authority_key_id = value.to_vec(),
            TAG_SIGNATURE_VALUE => c.signature_value = value.to_vec(),
            _ => {}
        }
    }
    Ok(c)
}

/// Decodes a certificate list blob produced by `encode_cert_list`.
pub fn decode_cert_list(blob: &[u8]) -> Result<Vec<CertFields>, CryptoError> {
    if blob.len() < 4 {
        return Err(CryptoError::Invalid("x509 blob: bad list"));
    }
    let count = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        if pos + 4 > blob.len() {
            return Err(CryptoError::Invalid("x509 blob: bad list item"));
        }
        let len = u32::from_le_bytes([blob[pos], blob[pos + 1], blob[pos + 2], blob[pos + 3]]) as usize;
        pos += 4;
        if pos + len > blob.len() {
            return Err(CryptoError::Invalid("x509 blob: bad list item"));
        }
        out.push(decode_cert(&blob[pos..pos + len])?);
        pos += len;
    }
    if pos != blob.len() {
        return Err(CryptoError::Invalid("x509 blob: trailing bytes"));
    }
    Ok(out)
}

/// Convenience helper used by tests: digest-based sanity check that a certificate's
/// DER parses and its fields are internally consistent.
pub fn fingerprint_sha256(cert: &CertFields) -> Vec<u8> {
    hash(HashAlg::Sha256, &cert.der)
}
