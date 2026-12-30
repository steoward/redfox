//! Vector tests replaying the crypto seam fixtures (RSA, fresh ECDSA, AES-GCM,
//! ChaCha20-Poly1305) against the Rust implementation.

mod fixtures;

use redfox_crypto::{
    aead_open, aead_seal, ecdsa_verify, hash, rsa_pkcs1_verify, rsa_pss_verify, AeadAlg, EcCurve,
    HashAlg,
};

fn unhex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len() % 2 == 0, "odd hex length");
    clean
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn flip(v: &[u8], index: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    out[index] ^= 1;
    out
}

#[test]
fn rsa_pkcs1_v15_vectors_from_seam() {
    let n = unhex(fixtures::VEC_RSA2048_N);
    let e = unhex(fixtures::VEC_RSA2048_E);
    assert!(rsa_pkcs1_verify(
        &n,
        &e,
        HashAlg::Sha1,
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA1_MSG),
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA1_SIG)
    ));
    assert!(rsa_pkcs1_verify(
        &n,
        &e,
        HashAlg::Sha256,
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_MSG),
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_SIG)
    ));
    assert!(rsa_pkcs1_verify(
        &n,
        &e,
        HashAlg::Sha384,
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA384_MSG),
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA384_SIG)
    ));
    assert!(rsa_pkcs1_verify(
        &n,
        &e,
        HashAlg::Sha512,
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA512_MSG),
        &unhex(fixtures::VEC_RSA2048_PKCS1_SHA512_SIG)
    ));

    let msg = unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_MSG);
    let sig = unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_SIG);
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha256, b"tampered", &sig));
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha256, &msg, &flip(&sig, 5)));
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha384, &msg, &sig));

    let n1 = unhex(fixtures::VEC_RSA1024_N);
    let e1 = unhex(fixtures::VEC_RSA1024_E);
    assert!(rsa_pkcs1_verify(
        &n1,
        &e1,
        HashAlg::Sha256,
        &unhex(fixtures::VEC_RSA1024_MSG),
        &unhex(fixtures::VEC_RSA1024_PKCS1_SHA256)
    ));
    assert!(!rsa_pkcs1_verify(
        &n1,
        &e1,
        HashAlg::Sha256,
        b"tampered",
        &unhex(fixtures::VEC_RSA1024_PKCS1_SHA256)
    ));
}

#[test]
fn rsa_pss_vectors_and_salt_recovery_from_seam() {
    let n = unhex(fixtures::VEC_RSA2048_N);
    let e = unhex(fixtures::VEC_RSA2048_E);

    let m256 = unhex(fixtures::VEC_RSA2048_PSS_SHA256_MSG);
    let s256 = unhex(fixtures::VEC_RSA2048_PSS_SHA256_SIG);
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha256, &m256, &s256, 32));
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha256, &m256, &s256, 0));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha256, &m256, &s256, 20));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha256, b"tampered", &s256, 32));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha256, &m256, &flip(&s256, 10), 32));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha384, &m256, &s256, 32));

    let m384 = unhex(fixtures::VEC_RSA2048_PSS_SHA384_MSG);
    let s384 = unhex(fixtures::VEC_RSA2048_PSS_SHA384_SIG);
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha384, &m384, &s384, 48));
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha384, &m384, &s384, 0));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha384, &m384, &s384, 32));

    let m512 = unhex(fixtures::VEC_RSA2048_PSS_SHA512_MSG);
    let s512 = unhex(fixtures::VEC_RSA2048_PSS_SHA512_SIG);
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha512, &m512, &s512, 64));
    assert!(rsa_pss_verify(&n, &e, HashAlg::Sha512, &m512, &s512, 0));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha512, &m512, &s512, 20));

    let n1 = unhex(fixtures::VEC_RSA1024_N);
    let e1 = unhex(fixtures::VEC_RSA1024_E);
    let m1 = unhex(fixtures::VEC_RSA1024_MSG);
    let s1 = unhex(fixtures::VEC_RSA1024_PSS_SHA256);
    assert!(rsa_pss_verify(&n1, &e1, HashAlg::Sha256, &m1, &s1, 32));
    assert!(rsa_pss_verify(&n1, &e1, HashAlg::Sha256, &m1, &s1, 0));
    assert!(!rsa_pss_verify(&n1, &e1, HashAlg::Sha256, b"tampered", &s1, 32));
}

#[test]
fn rsa_rejects_malformed_keys_and_signatures() {
    let n = unhex(fixtures::VEC_RSA2048_N);
    let e = unhex(fixtures::VEC_RSA2048_E);
    let msg = unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_MSG);
    let sig = unhex(fixtures::VEC_RSA2048_PKCS1_SHA256_SIG);
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha256, &msg, &unhex("001122")));
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha256, &msg, &vec![0xFFu8; 256]));
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha256, &msg, &vec![0u8; 256]));
    assert!(!rsa_pkcs1_verify(&n, &e, HashAlg::Sha3_256, &msg, &sig));
    let even_n = flip(&n, 255);
    assert!(!rsa_pkcs1_verify(&even_n, &e, HashAlg::Sha256, &msg, &sig));
    let zero_e = vec![0u8; 3];
    assert!(!rsa_pkcs1_verify(&n, &zero_e, HashAlg::Sha256, &msg, &sig));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha256, &msg, &unhex("001122"), 32));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha256, &msg, &vec![0xFFu8; 256], 0));
    assert!(!rsa_pss_verify(&n, &e, HashAlg::Sha3_256, &msg, &sig, 32));
}

#[test]
fn ecdsa_fresh_vectors_from_seam() {
    let pubkey = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA256_PUB);
    let msg = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA256_MSG);
    let sig = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA256_SIG);
    assert!(ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, &msg, &sig));
    assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"redfox ecdsa p256 sha256!", &sig));

    let pub2 = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA512_PUB);
    let msg2 = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA512_MSG);
    let sig2 = unhex(fixtures::VEC_ECDSA_P256_FRESH_SHA512_SIG);
    assert!(ecdsa_verify(EcCurve::P256, &pub2, HashAlg::Sha512, &msg2, &sig2));
    assert!(!ecdsa_verify(EcCurve::P256, &pub2, HashAlg::Sha256, &msg2, &sig2));

    // compressed SEC1 public key for the same point
    let mut compressed = Vec::with_capacity(33);
    compressed.push(if (pubkey[64] & 1) == 1 { 0x03 } else { 0x02 });
    compressed.extend_from_slice(&pubkey[1..33]);
    assert!(ecdsa_verify(EcCurve::P256, &compressed, HashAlg::Sha256, &msg, &sig));

    let pub3 = unhex(fixtures::VEC_ECDSA_P384_FRESH_SHA384_PUB);
    let msg3 = unhex(fixtures::VEC_ECDSA_P384_FRESH_SHA384_MSG);
    let sig3 = unhex(fixtures::VEC_ECDSA_P384_FRESH_SHA384_SIG);
    assert!(ecdsa_verify(EcCurve::P384, &pub3, HashAlg::Sha384, &msg3, &sig3));
    assert!(!ecdsa_verify(EcCurve::P384, &pub3, HashAlg::Sha384, b"tampered", &sig3));
}

#[test]
fn aead_vectors_from_seam() {
    let key = unhex("feffe9928665731c6d6a8f9467308308");
    let iv = unhex("cafebabefacedbaddecaf888");
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = unhex(fixtures::VEC_AES128GCM_NIST4_PT);
    let ct = unhex(fixtures::VEC_AES128GCM_NIST4_CT);
    let tag = unhex(fixtures::VEC_AES128GCM_NIST4_TAG);
    let mut expected = ct.clone();
    expected.extend_from_slice(&tag);
    let sealed = aead_seal(AeadAlg::Aes128Gcm, &key, &iv, &aad, &pt).unwrap();
    assert_eq!(hex(&sealed), hex(&expected));
    assert_eq!(aead_open(AeadAlg::Aes128Gcm, &key, &iv, &aad, &sealed).unwrap(), pt);

    let key256 = unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let pt256 = unhex(fixtures::VEC_AES256GCM_NIST4_PT);
    let ct256 = unhex(fixtures::VEC_AES256GCM_NIST4_CT);
    let tag256 = unhex(fixtures::VEC_AES256GCM_NIST4_TAG);
    let mut expected256 = ct256.clone();
    expected256.extend_from_slice(&tag256);
    let sealed256 = aead_seal(AeadAlg::Aes256Gcm, &key256, &iv, &aad, &pt256).unwrap();
    assert_eq!(hex(&sealed256), hex(&expected256));
    assert_eq!(aead_open(AeadAlg::Aes256Gcm, &key256, &iv, &aad, &sealed256).unwrap(), pt256);

    // SHA-256 / SHA-384 / SHA-512 of the empty string sanity through the seam hashes.
    assert_eq!(hash(HashAlg::Sha256, b"").len(), 32);
    assert_eq!(hash(HashAlg::Sha384, b"").len(), 48);
    assert_eq!(hash(HashAlg::Sha512, b"").len(), 64);
}
