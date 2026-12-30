//! Asymmetric primitives: X25519, Ed25519, ECDSA P-256/P-384 verification and
//! RSASSA-PKCS1-v1_5 / RSASSA-PSS verification.

use crate::hash::hash;
use crate::{CryptoError, HashAlg};
use digest::Digest;
use ed25519_dalek::{Signature as EdSignature, SigningKey, VerifyingKey as EdVerifyingKey};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{
    Signature as P384Signature, VerifyingKey as P384VerifyingKey,
};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pss::Pss;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
use signature::hazmat::PrehashVerifier;
use x25519_dalek::X25519_BASEPOINT_BYTES;

/// ECDSA curves supported by the `crypto` seam.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

impl EcCurve {
    /// C ABI discriminant: 1=P-256, 2=P-384.
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(EcCurve::P256),
            2 => Some(EcCurve::P384),
            _ => None,
        }
    }

    pub fn id(self) -> u32 {
        match self {
            EcCurve::P256 => 1,
            EcCurve::P384 => 2,
        }
    }
}

fn fixed32(bytes: &[u8], what: &'static str) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    if bytes.len() != 32 {
        return Err(CryptoError::Invalid(what));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

/// X25519 scalar multiplication (RFC 7748 §5) of a 32-byte scalar by a 32-byte u-coordinate.
pub fn x25519(scalar: &[u8], u: &[u8]) -> Result<[u8; 32], CryptoError> {
    let k = fixed32(scalar, "x25519 scalar must be 32 bytes")?;
    let uu = fixed32(u, "x25519 u-coordinate must be 32 bytes")?;
    Ok(x25519_dalek::x25519(k, uu))
}

/// X25519 public key: X25519(secret, 9).
pub fn x25519_public(secret: &[u8]) -> Result<[u8; 32], CryptoError> {
    let k = fixed32(secret, "x25519 secret must be 32 bytes")?;
    Ok(x25519_dalek::x25519(k, X25519_BASEPOINT_BYTES))
}

/// X25519 shared secret; rejects low-order peer points (all-zero output).
pub fn x25519_shared(secret: &[u8], peer_public: &[u8]) -> Result<[u8; 32], CryptoError> {
    let k = fixed32(secret, "x25519 secret must be 32 bytes")?;
    let peer = fixed32(peer_public, "x25519 peer public key must be 32 bytes")?;
    let shared = x25519_dalek::x25519(k, peer);
    if shared.iter().all(|b| *b == 0) {
        return Err(CryptoError::Invalid("x25519 low-order point"));
    }
    Ok(shared)
}

/// RFC 8032 Ed25519 signature verification (strict, non-malleable).
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != 32 || signature.len() != 64 {
        return false;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(public_key);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature);
    let Ok(vk) = EdVerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let sig = EdSignature::from_bytes(&sig_bytes);
    vk.verify_strict(message, &sig).is_ok()
}

/// RFC 8032 Ed25519 public key derivation from a 32-byte seed.
pub fn ed25519_public(seed: &[u8]) -> Result<[u8; 32], CryptoError> {
    let s = fixed32(seed, "ed25519 seed must be 32 bytes")?;
    let sk = SigningKey::from_bytes(&s);
    Ok(sk.verifying_key().to_bytes())
}

/// RFC 8032 Ed25519 deterministic signature from a 32-byte seed.
pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    let s = fixed32(seed, "ed25519 seed must be 32 bytes")?;
    let sk = SigningKey::from_bytes(&s);
    Ok(sk.sign(message).to_bytes())
}

/// FIPS 186-5 ECDSA prehash conversion: leftmost `field_len` bytes of the digest,
/// left-padded with zeros when the digest is shorter than the field.
fn ecdsa_prehash<const N: usize>(hash_alg: HashAlg, message: &[u8]) -> [u8; N] {
    let digest = hash(hash_alg, message);
    let mut pre = [0u8; N];
    if digest.len() >= N {
        pre.copy_from_slice(&digest[..N]);
    } else {
        pre[N - digest.len()..].copy_from_slice(&digest);
    }
    pre
}

/// ECDSA P-256/P-384 verification over a SEC1 public key (compressed or uncompressed)
/// and a strict DER ECDSA-Sig-Value signature.
pub fn ecdsa_verify(
    curve: EcCurve,
    public_key: &[u8],
    hash_alg: HashAlg,
    message: &[u8],
    signature_der: &[u8],
) -> bool {
    match curve {
        EcCurve::P256 => {
            let Ok(vk) = P256VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = P256Signature::from_der(signature_der) else {
                return false;
            };
            let pre = ecdsa_prehash::<32>(hash_alg, message);
            vk.verify_prehash(&pre, &sig).is_ok()
        }
        EcCurve::P384 => {
            let Ok(vk) = P384VerifyingKey::from_sec1_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = P384Signature::from_der(signature_der) else {
                return false;
            };
            let pre = ecdsa_prehash::<48>(hash_alg, message);
            vk.verify_prehash(&pre, &sig).is_ok()
        }
    }
}

fn rsa_public_key(n: &[u8], e: &[u8]) -> Option<RsaPublicKey> {
    let n = BigUint::from_bytes_be(n);
    let e = BigUint::from_bytes_be(e);
    RsaPublicKey::new(n, e).ok()
}

/// Extracts `(n, e)` from a DER `RSAPublicKey` (as stored in a certificate's
/// `public_key` field for RSA keys).
pub fn rsa_public_numbers(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = RsaPublicKey::from_pkcs1_der(der).ok()?;
    Some((key.n().to_bytes_be(), key.e().to_bytes_be()))
}

/// RSASSA-PKCS1-v1_5 verification (RFC 8017 §8.2.2) with SHA-1/256/384/512.
pub fn rsa_pkcs1_verify(
    n: &[u8],
    e: &[u8],
    hash_alg: HashAlg,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Some(key) = rsa_public_key(n, e) else {
        return false;
    };
    let hashed = hash(hash_alg, message);
    let scheme = match hash_alg {
        HashAlg::Sha1 => Pkcs1v15Sign::new::<sha1::Sha1>(),
        HashAlg::Sha256 => Pkcs1v15Sign::new::<sha2::Sha256>(),
        HashAlg::Sha384 => Pkcs1v15Sign::new::<sha2::Sha384>(),
        HashAlg::Sha512 => Pkcs1v15Sign::new::<sha2::Sha512>(),
        _ => return false,
    };
    key.verify(scheme, &hashed, signature).is_ok()
}

fn pss_verify_with<D>(key: &RsaPublicKey, hashed: &[u8], signature: &[u8], salt_len: usize) -> bool
where
    D: 'static + Digest + digest::DynDigest + Send + Sync,
{
    key.verify(Pss::new_with_salt::<D>(salt_len), hashed, signature)
        .is_ok()
}

fn pss_verify_auto<D>(key: &RsaPublicKey, hashed: &[u8], signature: &[u8]) -> bool
where
    D: 'static + Digest + digest::DynDigest + Send + Sync,
{
    let key_bits = key.n().bits();
    if key_bits < 16 {
        return false;
    }
    let em_bits = key_bits - 1;
    let em_len = (em_bits + 7) / 8;
    let h_len = <D as Digest>::output_size();
    if em_len < h_len + 2 {
        return false;
    }
    let max_salt = em_len - h_len - 2;
    // Try the common digest-length salt first, then every other valid length
    // (RFC 8017 §9.1.2 verification recovers any salt length).
    if h_len <= max_salt && pss_verify_with::<D>(key, hashed, signature, h_len) {
        return true;
    }
    for s in (0..=max_salt).rev() {
        if s == h_len {
            continue;
        }
        if pss_verify_with::<D>(key, hashed, signature, s) {
            return true;
        }
    }
    false
}

/// RSASSA-PSS verification (RFC 8017 §8.1.2/§9.1.2). `salt_len == 0` recovers any
/// valid salt length; otherwise the salt length must match exactly.
pub fn rsa_pss_verify(
    n: &[u8],
    e: &[u8],
    hash_alg: HashAlg,
    message: &[u8],
    signature: &[u8],
    salt_len: usize,
) -> bool {
    let Some(key) = rsa_public_key(n, e) else {
        return false;
    };
    let hashed = hash(hash_alg, message);
    macro_rules! run {
        ($d:ty) => {
            if salt_len > 0 {
                pss_verify_with::<$d>(&key, &hashed, signature, salt_len)
            } else {
                pss_verify_auto::<$d>(&key, &hashed, signature)
            }
        };
    }
    match hash_alg {
        HashAlg::Sha1 => run!(sha1::Sha1),
        HashAlg::Sha256 => run!(sha2::Sha256),
        HashAlg::Sha384 => run!(sha2::Sha384),
        HashAlg::Sha512 => run!(sha2::Sha512),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn x25519_rfc_7748_vectors() {
        // RFC 7748 §6.1 (Alice/Bob).
        let a_priv = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub = x25519_public(&a_priv).unwrap();
        assert_eq!(
            hex(&a_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let b_priv = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub = x25519_public(&b_priv).unwrap();
        assert_eq!(
            hex(&b_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let s1 = x25519_shared(&a_priv, &b_pub).unwrap();
        let s2 = x25519_shared(&b_priv, &a_pub).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            hex(&s1),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
        // RFC 7748 §5.2 test vector.
        let k = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&k, &u).unwrap()),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn x25519_rejects_low_order_points() {
        let secret = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let zero = [0u8; 32];
        assert!(matches!(x25519_shared(&secret, &zero), Err(CryptoError::Invalid(_))));
        assert!(matches!(x25519_public(&[1, 2]), Err(CryptoError::Invalid(_))));
        // Raw x25519 does not reject.
        assert_eq!(x25519(&secret, &zero).unwrap(), [0u8; 32]);
    }

    #[test]
    fn ed25519_rfc_8032_vectors() {
        // TEST 1 (empty message)
        let seed = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pubkey = ed25519_public(&seed).unwrap();
        assert_eq!(
            hex(&pubkey),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = ed25519_sign(&seed, b"").unwrap();
        assert_eq!(
            hex(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519_verify(&pubkey, b"", &sig));
        assert!(!ed25519_verify(&pubkey, b"x", &sig));

        // TEST 2 (one-byte message 0x72)
        let seed2 = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pub2 = ed25519_public(&seed2).unwrap();
        assert_eq!(
            hex(&pub2),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = ed25519_sign(&seed2, &[0x72]).unwrap();
        assert_eq!(
            hex(&sig2),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(ed25519_verify(&pub2, &[0x72], &sig2));

        // TEST 3 (two-byte message)
        let seed3 = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pub3 = ed25519_public(&seed3).unwrap();
        assert_eq!(
            hex(&pub3),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig3 = ed25519_sign(&seed3, &[0xaf, 0x82]).unwrap();
        assert_eq!(
            hex(&sig3),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        assert!(ed25519_verify(&pub3, &[0xaf, 0x82], &sig3));
        assert!(!ed25519_verify(&pub2, b"", &sig2));
        assert!(matches!(ed25519_public(&[1, 2]), Err(CryptoError::Invalid(_))));
    }

    #[test]
    fn ecdsa_p256_rfc_6979_vector() {
        let pubkey = unhex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        let sig = unhex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        assert!(ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &sig));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"samplf", &sig));
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &bad));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha384, b"sample", &sig));
        // compressed SEC1 form of the same point
        let mut compressed = Vec::with_capacity(33);
        compressed.push(if (pubkey[64] & 1) == 1 { 0x03 } else { 0x02 });
        compressed.extend_from_slice(&pubkey[1..33]);
        assert!(ecdsa_verify(EcCurve::P256, &compressed, HashAlg::Sha256, b"sample", &sig));
        // malformed keys/signatures
        let mut bad_point = pubkey.clone();
        bad_point[10] ^= 1;
        assert!(!ecdsa_verify(EcCurve::P256, &bad_point, HashAlg::Sha256, b"sample", &sig));
        assert!(!ecdsa_verify(EcCurve::P256, &[0x04], HashAlg::Sha256, b"sample", &sig));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &unhex("3000")));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &unhex("deadbeef")));
        let zero_sig = unhex("3006020100020100");
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &zero_sig));
        let n_sig = unhex("3026022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101");
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &n_sig));
    }

    #[test]
    fn ecdsa_p384_rfc_6979_vector() {
        let pubkey = unhex("04EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC138015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720");
        let sig = unhex("306602310094edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe4602310099ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8");
        assert!(ecdsa_verify(EcCurve::P384, &pubkey, HashAlg::Sha384, b"sample", &sig));
        assert!(!ecdsa_verify(EcCurve::P384, &pubkey, HashAlg::Sha384, b"samplf", &sig));
        assert!(!ecdsa_verify(EcCurve::P384, &pubkey, HashAlg::Sha256, b"sample", &sig));
    }

    #[test]
    fn ecdsa_other_hashes_and_malformed_der() {
        // The same P-256 key/signature must reject different hash algorithms and
        // trailing garbage in the DER signature.
        let pubkey = unhex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        let sig = unhex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        let mut trailing = sig.clone();
        trailing.push(0);
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha256, b"sample", &trailing));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha1, b"sample", &sig));
        assert!(!ecdsa_verify(EcCurve::P256, &pubkey, HashAlg::Sha512, b"sample", &sig));
    }
}
