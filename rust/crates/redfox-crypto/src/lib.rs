//! Redfox Rust security core: cryptographic primitives and X.509 validation.
//!
//! Every primitive is implemented with well-audited RustCrypto crates (no hand-rolled
//! cryptography) and exercised against FIPS/RFC vectors in the unit tests. The Blood
//! `crypto` seam keeps its public contract and routes these operations here through
//! the `redfox-ffi` C ABI.

pub mod aead;
pub mod asym;
pub mod hash;
pub mod x509;

pub use aead::{aead_open, aead_seal};
pub use asym::{
    ecdsa_verify, ed25519_public, ed25519_sign, ed25519_verify, rsa_pkcs1_verify, rsa_pss_verify,
    x25519, x25519_public, x25519_shared, EcCurve,
};
pub use hash::{hash, hkdf_expand, hkdf_extract, hmac, shake128, shake256};
pub use x509::{
    hostname_matches, parse_der, verify_chain, verify_signature, x509_hostname_matches, CertFields,
    VerifyError,
};

/// Errors returned by the Rust security core. The negative codes are part of the C ABI
/// documented in `rust/ffi/redfox_security.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Malformed input or failed parameter validation (`RF_ERR_INVALID`).
    Invalid(&'static str),
    /// AEAD tag verification failed (`RF_ERR_AUTH`).
    Authentication,
    /// Algorithm or key type not supported (`RF_ERR_UNSUPPORTED`).
    Unsupported(&'static str),
    /// Caller-provided output buffer is too small (`RF_ERR_BUFFER`).
    BufferTooSmall,
}

pub const RF_ERR_INVALID: i64 = -1;
pub const RF_ERR_AUTH: i64 = -2;
pub const RF_ERR_UNSUPPORTED: i64 = -3;
pub const RF_ERR_BUFFER: i64 = -4;

impl CryptoError {
    pub fn code(&self) -> i64 {
        match self {
            CryptoError::Invalid(_) => RF_ERR_INVALID,
            CryptoError::Authentication => RF_ERR_AUTH,
            CryptoError::Unsupported(_) => RF_ERR_UNSUPPORTED,
            CryptoError::BufferTooSmall => RF_ERR_BUFFER,
        }
    }
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Invalid(what) => write!(f, "invalid: {what}"),
            CryptoError::Authentication => write!(f, "authentication failed"),
            CryptoError::Unsupported(what) => write!(f, "unsupported: {what}"),
            CryptoError::BufferTooSmall => write!(f, "output buffer too small"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Hash algorithms supported by the `crypto` seam (FIPS 180-4 / FIPS 202).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl HashAlg {
    /// C ABI discriminant: 1=sha1, 2=sha256, 3=sha384, 4=sha512, 5..8=sha3-224..512.
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(HashAlg::Sha1),
            2 => Some(HashAlg::Sha256),
            3 => Some(HashAlg::Sha384),
            4 => Some(HashAlg::Sha512),
            5 => Some(HashAlg::Sha3_224),
            6 => Some(HashAlg::Sha3_256),
            7 => Some(HashAlg::Sha3_384),
            8 => Some(HashAlg::Sha3_512),
            _ => None,
        }
    }

    pub fn id(self) -> u32 {
        match self {
            HashAlg::Sha1 => 1,
            HashAlg::Sha256 => 2,
            HashAlg::Sha384 => 3,
            HashAlg::Sha512 => 4,
            HashAlg::Sha3_224 => 5,
            HashAlg::Sha3_256 => 6,
            HashAlg::Sha3_384 => 7,
            HashAlg::Sha3_512 => 8,
        }
    }

    pub fn len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 | HashAlg::Sha3_256 => 32,
            HashAlg::Sha384 | HashAlg::Sha3_384 => 48,
            HashAlg::Sha512 | HashAlg::Sha3_512 => 64,
            HashAlg::Sha3_224 => 28,
        }
    }
}

/// AEAD algorithms: 1=AES-128-GCM, 2=AES-256-GCM, 3=ChaCha20-Poly1305.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlg {
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(AeadAlg::Aes128Gcm),
            2 => Some(AeadAlg::Aes256Gcm),
            3 => Some(AeadAlg::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn id(self) -> u32 {
        match self {
            AeadAlg::Aes128Gcm => 1,
            AeadAlg::Aes256Gcm => 2,
            AeadAlg::ChaCha20Poly1305 => 3,
        }
    }
}

/// Fill `out` with bytes from the operating system CSPRNG.
pub fn random_bytes(out: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(out).map_err(|_| CryptoError::Unsupported("OS random source unavailable"))
}

/// Constant-time byte comparison (used for MAC/tag equality checks outside AEAD).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
