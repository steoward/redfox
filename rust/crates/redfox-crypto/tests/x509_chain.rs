//! X.509 parsing, signature verification, chain validation and hostname matching tests
//! against the crypto seam fixtures, including the real example.com chain captured
//! 2026-12-30.

mod fixtures;

use base64::Engine;
use redfox_crypto::x509::{
    decode_cert, encode_cert, encode_cert_list, parse_der, verify_chain, verify_signature,
    x509_hostname_matches, CertFields, VerifyError,
};
use redfox_crypto::hostname_matches;

const TEST_NOW: u64 = 1893456000;

fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            inside = true;
            current.clear();
        } else if line.starts_with("-----END ") {
            if inside {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(current.as_bytes())
                    .expect("base64 PEM body");
                out.push(der);
            }
            inside = false;
        } else if inside {
            current.push_str(line);
        }
    }
    out
}

fn load_one(pem: &str) -> CertFields {
    let blocks = pem_blocks(pem);
    assert!(!blocks.is_empty(), "no PEM blocks");
    parse_der(&blocks[0]).expect("certificate parses")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn parses_generated_p256_leaf_certificate() {
    let leaf = load_one(fixtures::PEM_LEAF_P256);
    assert_eq!(leaf.version, 3);
    assert_ne!(leaf.issuer_raw, leaf.subject_raw);
    assert_eq!(hex(&leaf.serial), "2001");
    assert_eq!(leaf.signature_algorithm, "1.2.840.10045.4.3.2");
    assert_eq!(leaf.signature_algorithm_name, "ecdsa-with-SHA256");
    assert_eq!(leaf.signature_hash, "sha256");
    assert_eq!(leaf.pss_salt_len, -1);
    assert_eq!(leaf.issuer, "C=US, O=Redfox, CN=Redfox Test Intermediate CA");
    assert_eq!(leaf.subject, "C=US, O=Redfox, CN=leaf.example.test");
    assert_eq!(leaf.subject_cn, "leaf.example.test");
    assert_eq!(leaf.not_before, 1798641558);
    assert_eq!(leaf.not_after, 2317041558);
    assert_eq!(leaf.public_key_algorithm, "1.2.840.10045.2.1");
    assert_eq!(leaf.public_key_algorithm_name, "id-ecPublicKey");
    assert_eq!(leaf.ec_curve, "1.2.840.10045.3.1.7");
    assert_eq!(leaf.ec_curve_name, "prime256v1");
    assert_eq!(leaf.public_key.len(), 65);
    assert_eq!(leaf.public_key[0], 0x04);
    assert_eq!(leaf.san_dns.len(), 2);
    assert_eq!(leaf.san_dns[0], "leaf.example.test");
    assert_eq!(leaf.san_dns[1], "*.wild.example.test");
    assert_eq!(leaf.san_ip.len(), 1);
    assert_eq!(hex(&leaf.san_ip[0]), "7f000001");
    assert!(leaf.san_uri.is_empty());
    assert!(!leaf.is_ca);
    assert_eq!(leaf.path_len, -1);
    assert_eq!(leaf.key_usage, 1);
    assert_eq!(leaf.ext_key_usage.len(), 1);
    assert_eq!(leaf.ext_key_usage[0], "1.3.6.1.5.5.7.3.1");
    assert_eq!(leaf.subject_key_id.len(), 20);
    assert_eq!(leaf.authority_key_id.len(), 20);
    assert!(leaf.signature_value.len() > 60);
    assert!(leaf.tbs_der.len() > 300);
    assert!(leaf.der.len() > leaf.tbs_der.len());
    // TLV round-trip through the FFI blob encoding.
    let decoded = decode_cert(&encode_cert(&leaf)).unwrap();
    assert_eq!(decoded, leaf);
}

#[test]
fn parses_ca_rsa_p384_ed25519_and_pss_certificates() {
    let root = load_one(fixtures::PEM_ROOT);
    assert_eq!(root.issuer_raw, root.subject_raw);
    assert_eq!(hex(&root.serial), "47eaef69ddb4e6cb8506f6c5463c40fe7246ae26");
    assert!(root.is_ca);
    assert_eq!(root.path_len, -1);
    assert_eq!(root.key_usage, 96);
    assert_eq!(root.signature_algorithm_name, "sha256WithRSAEncryption");
    assert_eq!(root.public_key_algorithm_name, "rsaEncryption");
    assert_eq!(root.public_key[0], 0x30);
    assert_eq!(root.subject_cn, "Redfox Test Root CA");
    assert_eq!(root.issuer, root.subject);

    let inter = load_one(fixtures::PEM_INTER);
    assert!(inter.is_ca);
    assert_eq!(inter.path_len, 0);
    assert_eq!(inter.key_usage, 96);
    assert_eq!(inter.ec_curve_name, "prime256v1");
    assert_eq!(hex(&inter.serial), "1001");

    let rsa_leaf = load_one(fixtures::PEM_LEAF_RSA);
    assert_eq!(rsa_leaf.public_key_algorithm_name, "rsaEncryption");
    assert_eq!(rsa_leaf.key_usage, 5);
    assert_eq!(rsa_leaf.signature_algorithm_name, "sha256WithRSAEncryption");
    assert_eq!(rsa_leaf.san_dns[0], "rsa.example.test");

    let p384_leaf = load_one(fixtures::PEM_LEAF_P384);
    assert_eq!(p384_leaf.ec_curve_name, "secp384r1");
    assert_eq!(p384_leaf.signature_algorithm_name, "ecdsa-with-SHA384");
    assert_eq!(p384_leaf.signature_hash, "sha384");
    assert_eq!(p384_leaf.public_key.len(), 97);

    let ed_leaf = load_one(fixtures::PEM_LEAF_ED25519);
    assert_eq!(ed_leaf.public_key_algorithm, "1.3.101.112");
    assert_eq!(ed_leaf.public_key_algorithm_name, "Ed25519");
    assert_eq!(ed_leaf.public_key.len(), 32);

    let pss_leaf = load_one(fixtures::PEM_LEAF_PSS);
    assert_eq!(pss_leaf.signature_algorithm, "1.2.840.113549.1.1.10");
    assert_eq!(pss_leaf.signature_algorithm_name, "RSASSA-PSS");
    assert_eq!(pss_leaf.signature_hash, "sha256");
    assert_eq!(pss_leaf.pss_salt_len, 32);

    let expired = load_one(fixtures::PEM_LEAF_EXPIRED);
    assert_eq!(expired.not_before, 1577836800);
    assert_eq!(expired.not_after, 1609459200);

    let edca = load_one(fixtures::PEM_LEAF_EDCA);
    assert_eq!(edca.signature_algorithm_name, "Ed25519");
    assert_eq!(edca.signature_hash, "");
    assert_eq!(edca.issuer, "CN=Redfox Ed25519 Root CA");
}

#[test]
fn verifies_signatures_and_valid_chains() {
    let root = load_one(fixtures::PEM_ROOT);
    let inter = load_one(fixtures::PEM_INTER);
    let leaf = load_one(fixtures::PEM_LEAF_P256);
    let rsa_leaf = load_one(fixtures::PEM_LEAF_RSA);
    let p384_leaf = load_one(fixtures::PEM_LEAF_P384);
    let ed_leaf = load_one(fixtures::PEM_LEAF_ED25519);
    let pss_leaf = load_one(fixtures::PEM_LEAF_PSS);
    let root_ed = load_one(fixtures::PEM_ROOT_ED);
    let edca = load_one(fixtures::PEM_LEAF_EDCA);

    assert!(verify_signature(&leaf, &inter));
    assert!(verify_signature(&inter, &root));
    assert!(verify_signature(&rsa_leaf, &root));
    assert!(verify_signature(&p384_leaf, &inter));
    assert!(verify_signature(&ed_leaf, &inter));
    assert!(verify_signature(&pss_leaf, &root));
    assert!(verify_signature(&edca, &root_ed));
    assert!(!verify_signature(&leaf, &root));

    let roots1 = vec![root.clone()];
    assert_eq!(verify_chain(&[leaf.clone(), inter.clone()], "leaf.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[leaf.clone(), inter.clone()], "a.wild.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[leaf.clone(), inter.clone()], "127.0.0.1", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[rsa_leaf.clone()], "rsa.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[p384_leaf.clone(), inter.clone()], "p384.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[ed_leaf.clone(), inter.clone()], "ed25519.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[pss_leaf.clone()], "pss.example.test", &roots1, TEST_NOW), Ok(0));
    assert_eq!(verify_chain(&[edca.clone()], "edca.example.test", &[root_ed.clone()], TEST_NOW), Ok(0));

    let roots2 = vec![root_ed.clone(), root.clone()];
    assert_eq!(verify_chain(&[rsa_leaf.clone()], "rsa.example.test", &roots2, TEST_NOW), Ok(1));
}

#[test]
fn verifies_the_real_example_com_chain() {
    let leaf = load_one(fixtures::PEM_EXAMPLE_0);
    let inter1 = load_one(fixtures::PEM_EXAMPLE_1);
    let inter2 = load_one(fixtures::PEM_EXAMPLE_2);
    let root = load_one(fixtures::PEM_EXAMPLE_3);
    assert_eq!(leaf.subject_cn, "example.com");
    assert_eq!(leaf.san_dns.len(), 2);
    assert_eq!(leaf.san_dns[0], "example.com");
    assert_eq!(leaf.ec_curve_name, "prime256v1");
    assert_eq!(inter2.ec_curve_name, "secp384r1");
    assert!(verify_signature(&leaf, &inter1));
    assert!(verify_signature(&inter1, &inter2));
    assert!(verify_signature(&inter2, &root));

    let now: u64 = 1798675200;
    let roots = vec![root.clone()];
    let chain = vec![leaf.clone(), inter1.clone(), inter2.clone()];
    assert_eq!(verify_chain(&chain, "example.com", &roots, now), Ok(0));
    assert_eq!(verify_chain(&chain, "www.example.com", &roots, now), Ok(0));
    assert_eq!(
        verify_chain(&chain, "evil.example", &roots, now),
        Err(VerifyError::HostnameMismatch)
    );
    let expired_now: u64 = 1900000000;
    assert_eq!(
        verify_chain(&chain, "example.com", &roots, expired_now),
        Err(VerifyError::Expired { index: 0 })
    );
}

#[test]
fn rejects_expired_mismatched_untrusted_and_tampered_chains() {
    let root = load_one(fixtures::PEM_ROOT);
    let inter = load_one(fixtures::PEM_INTER);
    let leaf = load_one(fixtures::PEM_LEAF_P256);
    let expired = load_one(fixtures::PEM_LEAF_EXPIRED);
    let self_signed = load_one(fixtures::PEM_LEAF_SELF);
    let roots = vec![root.clone()];

    assert_eq!(
        verify_chain(&[expired.clone(), inter.clone()], "expired.example.test", &roots, TEST_NOW),
        Err(VerifyError::Expired { index: 0 })
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "leaf.example.test", &roots, 1700000000),
        Err(VerifyError::NotYetValid { index: 0 })
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "other.example.test", &roots, TEST_NOW),
        Err(VerifyError::HostnameMismatch)
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "a.b.wild.example.test", &roots, TEST_NOW),
        Err(VerifyError::HostnameMismatch)
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "wild.example.test", &roots, TEST_NOW),
        Err(VerifyError::HostnameMismatch)
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "leaf.example.test", &[self_signed.clone()], TEST_NOW),
        Err(VerifyError::UntrustedRoot)
    );
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "leaf.example.test", &[], TEST_NOW),
        Err(VerifyError::UntrustedRoot)
    );
    assert_eq!(
        verify_chain(&[leaf.clone()], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::UntrustedRoot)
    );
    assert_eq!(
        verify_chain(&[self_signed.clone()], "selfsigned.example.test", &[self_signed.clone()], TEST_NOW),
        Ok(0)
    );
    assert_eq!(
        verify_chain(&[], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::EmptyChain)
    );

    let mut bad_sig = leaf.clone();
    bad_sig.signature_value[0] ^= 1;
    assert_eq!(
        verify_chain(&[bad_sig, inter.clone()], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::BadSignature { index: 0 })
    );

    let mut bad_inter = inter.clone();
    bad_inter.signature_value[0] ^= 1;
    assert_eq!(
        verify_chain(&[leaf.clone(), bad_inter], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::BadSignature { index: 1 })
    );

    let mut non_ca = inter.clone();
    non_ca.is_ca = false;
    assert_eq!(
        verify_chain(&[leaf.clone(), non_ca], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::NotACa { index: 1 })
    );

    let mut limited_root = root.clone();
    limited_root.path_len = 0;
    assert_eq!(
        verify_chain(&[leaf.clone(), inter.clone()], "leaf.example.test", &[limited_root], TEST_NOW),
        Err(VerifyError::PathLenExceeded { index: 2 })
    );

    let mut bad_usage = leaf.clone();
    bad_usage.key_usage = 64;
    assert_eq!(
        verify_chain(&[bad_usage, inter.clone()], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::KeyUsageMissing { index: 0 })
    );

    let mut bad_eku = leaf.clone();
    bad_eku.ext_key_usage = vec!["1.3.6.1.5.5.7.3.2".to_string()];
    assert_eq!(
        verify_chain(&[bad_eku, inter.clone()], "leaf.example.test", &roots, TEST_NOW),
        Err(VerifyError::KeyUsageMissing { index: 0 })
    );
}

#[test]
fn hostname_matching_helper() {
    assert!(hostname_matches("example.com", "example.com"));
    assert!(hostname_matches("example.com", "EXAMPLE.COM"));
    assert!(hostname_matches("example.com.", "example.com"));
    assert!(hostname_matches("*.example.com", "a.example.com"));
    assert!(hostname_matches("*.example.com", "A.EXAMPLE.COM"));
    assert!(!hostname_matches("*.example.com", "example.com"));
    assert!(!hostname_matches("*.example.com", "a.b.example.com"));
    assert!(!hostname_matches("example.com", "www.example.com"));
    assert!(!hostname_matches("a.*.example.com", "a.b.example.com"));
    assert!(!hostname_matches("", "example.com"));
    assert!(!hostname_matches("*", "example.com"));
    assert!(!hostname_matches("*.com", ".com"));
}

#[test]
fn hostname_matching_for_ipv6_sans_and_cn_fallback() {
    let leaf = load_one(fixtures::PEM_LEAF_P256);
    let mut v6 = leaf.clone();
    v6.san_ip = vec![
        unhex("20010db8000000000000000000000001"),
        unhex("00000000000000000000000000000001"),
    ];
    assert!(x509_hostname_matches(&v6, "2001:db8::1"));
    assert!(x509_hostname_matches(&v6, "2001:0DB8:0:0:0:0:0:1"));
    assert!(x509_hostname_matches(&v6, "::1"));
    assert!(!x509_hostname_matches(&v6, "2001:db8::2"));
    assert!(!x509_hostname_matches(&v6, "127.0.0.1"));
    assert!(!x509_hostname_matches(&v6, "::zz"));

    let root_ed = load_one(fixtures::PEM_ROOT_ED);
    assert!(x509_hostname_matches(&root_ed, "redfox ed25519 root ca"));
    assert!(!x509_hostname_matches(&root_ed, "redfox ed25519 root ca.example"));
}

#[test]
fn parse_rejects_malformed_input() {
    assert!(parse_der(&unhex("3003020101")).is_err());
    assert!(parse_der(&unhex("deadbeef")).is_err());
    assert!(parse_der(&[]).is_err());
}

#[test]
fn cert_list_blob_roundtrip() {
    let root = load_one(fixtures::PEM_ROOT);
    let inter = load_one(fixtures::PEM_INTER);
    let leaf = load_one(fixtures::PEM_LEAF_P256);
    let chain = vec![leaf, inter];
    let blob = encode_cert_list(&chain);
    let decoded = redfox_crypto::x509::decode_cert_list(&blob).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].subject_cn, chain[0].subject_cn);
    let roots = encode_cert_list(&[root]);
    assert_eq!(redfox_crypto::x509::decode_cert_list(&roots).unwrap().len(), 1);
}
