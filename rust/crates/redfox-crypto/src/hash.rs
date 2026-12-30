//! Hashes (SHA-1/2/3, SHAKE), HMAC and HKDF backed by the RustCrypto crates.

use crate::{CryptoError, HashAlg};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
};

/// One-shot digest for `alg` (FIPS 180-4 / FIPS 202).
pub fn hash(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => Sha1::digest(data).to_vec(),
        HashAlg::Sha256 => Sha256::digest(data).to_vec(),
        HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        HashAlg::Sha3_224 => Sha3_224::digest(data).to_vec(),
        HashAlg::Sha3_256 => Sha3_256::digest(data).to_vec(),
        HashAlg::Sha3_384 => Sha3_384::digest(data).to_vec(),
        HashAlg::Sha3_512 => Sha3_512::digest(data).to_vec(),
    }
}

/// SHAKE128 extendable-output function (FIPS 202).
pub fn shake128(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = Shake128::default();
    hasher.update(data);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// SHAKE256 extendable-output function (FIPS 202).
pub fn shake256(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    hasher.update(data);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

macro_rules! hmac_dispatch {
    ($digest:ty, $key:expr, $data:expr) => {{
        let mut mac = <Hmac<$digest> as Mac>::new_from_slice($key)
            .map_err(|_| CryptoError::Invalid("hmac key"))?;
        mac.update($data);
        Ok(mac.finalize().into_bytes().to_vec())
    }};
}

/// HMAC (RFC 2104) over any supported hash, including HMAC-SHA3 with the sponge rates.
pub fn hmac(alg: HashAlg, key: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match alg {
        HashAlg::Sha1 => hmac_dispatch!(Sha1, key, data),
        HashAlg::Sha256 => hmac_dispatch!(Sha256, key, data),
        HashAlg::Sha384 => hmac_dispatch!(Sha384, key, data),
        HashAlg::Sha512 => hmac_dispatch!(Sha512, key, data),
        HashAlg::Sha3_224 => hmac_dispatch!(Sha3_224, key, data),
        HashAlg::Sha3_256 => hmac_dispatch!(Sha3_256, key, data),
        HashAlg::Sha3_384 => hmac_dispatch!(Sha3_384, key, data),
        HashAlg::Sha3_512 => hmac_dispatch!(Sha3_512, key, data),
    }
}

/// HKDF-Extract (RFC 5869 §2.2). An empty salt is treated as `HashLen` zero bytes.
pub fn hkdf_extract(alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if salt.is_empty() {
        let zeros = vec![0u8; alg.len()];
        return hmac(alg, &zeros, ikm);
    }
    hmac(alg, salt, ikm)
}

/// HKDF-Expand (RFC 5869 §2.3). Fails when `len > 255 * HashLen`.
pub fn hkdf_expand(
    alg: HashAlg,
    prk: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let hlen = alg.len();
    if len > 255 * hlen {
        return Err(CryptoError::Invalid(
            "hkdf output length exceeds 255 * HashLen",
        ));
    }
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut input = Vec::with_capacity(t.len() + info.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(info);
        input.push(counter);
        t = hmac(alg, prk, &input)?;
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(len);
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn sha1_fips_180_4_vectors() {
        assert_eq!(hex(&hash(HashAlg::Sha1, b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hex(&hash(HashAlg::Sha1, b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(hex(&hash(HashAlg::Sha1, b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn sha256_fips_180_4_vectors() {
        assert_eq!(
            hex(&hash(HashAlg::Sha256, b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha256, b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha256, b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha384_sha512_fips_180_4_vectors() {
        assert_eq!(
            hex(&hash(HashAlg::Sha384, b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha512, b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha512, b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    #[test]
    fn sha3_fips_202_vectors() {
        assert_eq!(hex(&hash(HashAlg::Sha3_224, b"")), "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
        assert_eq!(hex(&hash(HashAlg::Sha3_256, b"")), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        assert_eq!(
            hex(&hash(HashAlg::Sha3_384, b"")),
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha3_512, b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha3_256, b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&hash(HashAlg::Sha3_512, b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            hex(&shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        assert_eq!(
            hex(&shake256(b"", 64)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
    }

    #[test]
    fn hmac_rfc_4231_vectors() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(hex(&hmac(HashAlg::Sha256, &key, data).unwrap()), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(hex(&hmac(HashAlg::Sha1, &key, data).unwrap()), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(
            hex(&hmac(HashAlg::Sha384, &key, data).unwrap()),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        assert_eq!(
            hex(&hmac(HashAlg::Sha512, &key, data).unwrap()),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        let long_key = vec![0xaau8; 131];
        assert_eq!(
            hex(&hmac(HashAlg::Sha256, &long_key, b"Test Using Larger Than Block-Size Key - Hash Key First").unwrap()),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // HMAC-SHA3-256 (rate 136) sanity: RFC-style key/data through our hmac.
        let mac = hmac(HashAlg::Sha3_256, b"key", b"data").unwrap();
        assert_eq!(mac.len(), 32);
    }

    #[test]
    fn hkdf_rfc_5869_case_1() {
        let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm).unwrap();
        assert_eq!(hex(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 42).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_rfc_5869_case_3_empty_salt_info() {
        let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let prk = hkdf_extract(HashAlg::Sha256, &[], &ikm).unwrap();
        assert_eq!(hex(&prk), "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
        let okm = hkdf_expand(HashAlg::Sha256, &prk, &[], 42).unwrap();
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn hkdf_bounds_and_sha384_sha512() {
        let prk = hkdf_extract(HashAlg::Sha384, b"salt", b"ikm").unwrap();
        assert_eq!(prk.len(), 48);
        assert_eq!(hkdf_expand(HashAlg::Sha384, &prk, b"info", 80).unwrap().len(), 80);
        assert!(hkdf_expand(HashAlg::Sha384, &prk, b"info", 255 * 48 + 1).is_err());
        let prk = hkdf_extract(HashAlg::Sha512, b"salt", b"ikm").unwrap();
        assert_eq!(prk.len(), 64);
        assert_eq!(hkdf_expand(HashAlg::Sha512, &prk, b"info", 100).unwrap().len(), 100);
    }
}
