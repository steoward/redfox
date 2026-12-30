//! AEAD seal/open: AES-128-GCM, AES-256-GCM (NIST SP 800-38D) and
//! ChaCha20-Poly1305 (RFC 8439), via `aes-gcm` and `chacha20poly1305`.

use crate::{AeadAlg, CryptoError};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;

fn validate_key(alg: AeadAlg, key: &[u8]) -> Result<(), CryptoError> {
    match alg {
        AeadAlg::Aes128Gcm => {
            if key.len() != 16 {
                return Err(CryptoError::Invalid("AES-128-GCM key must be 16 bytes"));
            }
        }
        AeadAlg::Aes256Gcm => {
            if key.len() != 32 {
                return Err(CryptoError::Invalid("AES-256-GCM key must be 32 bytes"));
            }
        }
        AeadAlg::ChaCha20Poly1305 => {
            if key.len() != 32 {
                return Err(CryptoError::Invalid(
                    "ChaCha20-Poly1305 key must be 32 bytes",
                ));
            }
        }
    }
    if key.len() != 16 && key.len() != 32 {
        return Err(CryptoError::Invalid("AEAD key length"));
    }
    Ok(())
}

fn validate_nonce(nonce: &[u8]) -> Result<(), CryptoError> {
    if nonce.len() != 12 {
        return Err(CryptoError::Invalid("AEAD nonce must be 12 bytes"));
    }
    Ok(())
}

/// Seals `plaintext`, returning ciphertext followed by the 16-byte authentication tag.
pub fn aead_seal(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_key(alg, key)?;
    validate_nonce(nonce)?;
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let nonce = Nonce::from_slice(nonce);
    match alg {
        AeadAlg::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::Invalid("AES-GCM key"))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|_| CryptoError::Invalid("AES-GCM seal failed"))
        }
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Invalid("AES-GCM key"))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|_| CryptoError::Invalid("AES-GCM seal failed"))
        }
        AeadAlg::ChaCha20Poly1305 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Invalid("ChaCha20-Poly1305 key"))?;
            cipher
                .encrypt(nonce, payload)
                .map_err(|_| CryptoError::Invalid("ChaCha20-Poly1305 seal failed"))
        }
    }
}

/// Opens `sealed` (ciphertext followed by the 16-byte tag). Fails
/// `CryptoError::Authentication` when the tag does not verify.
pub fn aead_open(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_key(alg, key)?;
    validate_nonce(nonce)?;
    let payload = Payload { msg: sealed, aad };
    let nonce = Nonce::from_slice(nonce);
    let opened = match alg {
        AeadAlg::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::Invalid("AES-GCM key"))?;
            cipher.decrypt(nonce, payload)
        }
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Invalid("AES-GCM key"))?;
            cipher.decrypt(nonce, payload)
        }
        AeadAlg::ChaCha20Poly1305 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::Invalid("ChaCha20-Poly1305 key"))?;
            cipher.decrypt(nonce, payload)
        }
    };
    opened.map_err(|_| CryptoError::Authentication)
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
    fn aes_128_gcm_nist_case_2() {
        let key = unhex("00000000000000000000000000000000");
        let iv = unhex("000000000000000000000000");
        let pt = unhex("00000000000000000000000000000000");
        let sealed = aead_seal(AeadAlg::Aes128Gcm, &key, &iv, &[], &pt).unwrap();
        assert_eq!(hex(&sealed), "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
        assert_eq!(aead_open(AeadAlg::Aes128Gcm, &key, &iv, &[], &sealed).unwrap(), pt);
    }

    #[test]
    fn aes_128_gcm_nist_case_4_with_aad() {
        let key = unhex("feffe9928665731c6d6a8f9467308308");
        let iv = unhex("cafebabefacedbaddecaf888");
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let sealed = aead_seal(AeadAlg::Aes128Gcm, &key, &iv, &aad, &pt).unwrap();
        assert_eq!(
            hex(&sealed),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47"
        );
        assert_eq!(aead_open(AeadAlg::Aes128Gcm, &key, &iv, &aad, &sealed).unwrap(), pt);
        assert_eq!(
            aead_open(AeadAlg::Aes128Gcm, &key, &iv, &unhex("00").unwrap(), &sealed),
            Err(CryptoError::Authentication)
        );
    }

    #[test]
    fn aes_256_gcm_nist_case_2() {
        let key = unhex("0000000000000000000000000000000000000000000000000000000000000000");
        let iv = unhex("000000000000000000000000");
        let pt = unhex("00000000000000000000000000000000");
        let sealed = aead_seal(AeadAlg::Aes256Gcm, &key, &iv, &[], &pt).unwrap();
        assert_eq!(hex(&sealed), "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
        assert_eq!(aead_open(AeadAlg::Aes256Gcm, &key, &iv, &[], &sealed).unwrap(), pt);
    }

    #[test]
    fn chacha20_poly1305_rfc_8439_2_8_2() {
        let key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = unhex("070000004041424344454647");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = aead_seal(AeadAlg::ChaCha20Poly1305, &key, &nonce, &aad, pt).unwrap();
        assert_eq!(
            hex(&sealed),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(aead_open(AeadAlg::ChaCha20Poly1305, &key, &nonce, &aad, &sealed).unwrap(), pt);
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert_eq!(
            aead_open(AeadAlg::ChaCha20Poly1305, &key, &nonce, &aad, &tampered),
            Err(CryptoError::Authentication)
        );
    }

    #[test]
    fn parameter_validation() {
        let key16 = vec![0u8; 16];
        let key32 = vec![0u8; 32];
        let iv = vec![0u8; 12];
        assert!(matches!(
            aead_seal(AeadAlg::Aes256Gcm, &key16, &iv, &[], b"x"),
            Err(CryptoError::Invalid(_))
        ));
        assert!(matches!(
            aead_seal(AeadAlg::Aes128Gcm, &key32, &iv, &[], b"x"),
            Err(CryptoError::Invalid(_))
        ));
        assert!(matches!(
            aead_seal(AeadAlg::ChaCha20Poly1305, &key16, &iv, &[], b"x"),
            Err(CryptoError::Invalid(_))
        ));
        assert!(matches!(
            aead_seal(AeadAlg::Aes128Gcm, &key16, &[0u8; 11], &[], b"x"),
            Err(CryptoError::Invalid(_))
        ));
        // Short ciphertext is an authentication failure, not a panic.
        assert_eq!(
            aead_open(AeadAlg::Aes128Gcm, &key16, &iv, &[], &[1, 2, 3]),
            Err(CryptoError::Authentication)
        );
    }
}
