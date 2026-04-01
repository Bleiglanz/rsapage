use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};

use rsa::pkcs8::EncodePublicKey;
use rsa::pss::{SigningKey, VerifyingKey};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use signature::{SignatureEncoding, Signer, Verifier};

pub const KEY_BITS: usize = 2048;
pub const AES_KEY_LEN: usize = 32;
pub const AES_NONCE_LEN: usize = 12;
pub const ARGON2_M_COST: u32 = 8192;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;

pub fn oaep_padding() -> Oaep {
    Oaep::new::<Sha256>()
}

pub fn derive_seed(passphrase: &str) -> [u8; 32] {
    let salt = Sha256::digest(
        [b"rsapage-argon2-salt-v1-".as_slice(), passphrase.as_bytes()].concat(),
    );
    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32)).unwrap(),
    );
    let mut seed = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut seed)
        .unwrap();
    seed
}

pub fn generate_keypair(passphrase: &str) -> (RsaPrivateKey, RsaPublicKey) {
    let seed = derive_seed(passphrase);
    let mut rng = ChaCha20Rng::from_seed(seed);
    let priv_key = RsaPrivateKey::new(&mut rng, KEY_BITS).unwrap();
    let pub_key = priv_key.to_public_key();
    (priv_key, pub_key)
}

/// SHA-256 fingerprint of the DER-encoded public key, formatted as colon-separated hex.
pub fn fingerprint(pub_key: &RsaPublicKey) -> String {
    let der = pub_key
        .to_public_key_der()
        .expect("failed to encode public key");
    let hash = Sha256::digest(der.as_bytes());
    hash.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Sign data with RSA-PSS-SHA256.
pub fn sign(priv_key: &RsaPrivateKey, data: &[u8]) -> Vec<u8> {
    let signing_key = SigningKey::<Sha256>::new(priv_key.clone());
    let sig = signing_key.sign(data);
    sig.to_vec()
}

/// Verify an RSA-PSS-SHA256 signature.
pub fn verify(pub_key: &RsaPublicKey, data: &[u8], signature_bytes: &[u8]) -> Result<(), String> {
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key.clone());
    let sig = rsa::pss::Signature::try_from(signature_bytes)
        .map_err(|e| format!("Invalid signature format: {e}"))?;
    verifying_key
        .verify(data, &sig)
        .map_err(|e| format!("Signature verification failed: {e}"))
}

pub fn hybrid_encrypt(pub_key: &RsaPublicKey, plaintext: &[u8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();

    let aes_key_bytes: [u8; AES_KEY_LEN] = rng.r#gen();
    let nonce_bytes: [u8; AES_NONCE_LEN] = rng.r#gen();

    let cipher = Aes256Gcm::new_from_slice(&aes_key_bytes).unwrap();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aes_ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

    let rsa_encrypted_key = pub_key
        .encrypt(&mut rng, oaep_padding(), &aes_key_bytes)
        .unwrap();

    let mut output = Vec::with_capacity(rsa_encrypted_key.len() + AES_NONCE_LEN + aes_ciphertext.len());
    output.extend_from_slice(&rsa_encrypted_key);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&aes_ciphertext);
    output
}

pub fn hybrid_decrypt(priv_key: &RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>, String> {
    let rsa_key_len = KEY_BITS / 8;
    let min_len = rsa_key_len + AES_NONCE_LEN + 1;
    if data.len() < min_len {
        return Err(format!(
            "Data too short ({} bytes, need at least {}).\n\
            The ciphertext appears incomplete — make sure you copied it entirely.",
            data.len(),
            min_len
        ));
    }

    let rsa_enc_key = &data[..rsa_key_len];
    let nonce_bytes = &data[rsa_key_len..rsa_key_len + AES_NONCE_LEN];
    let aes_ciphertext = &data[rsa_key_len + AES_NONCE_LEN..];

    let aes_key_bytes = priv_key
        .decrypt(oaep_padding(), rsa_enc_key)
        .map_err(|_| "RSA decryption failed. This usually means:\n\
            - The message was not encrypted for this key pair\n\
            - The passphrase is different from the one used by the sender\n\
            - The ciphertext was corrupted or truncated".to_string())?;

    let cipher = Aes256Gcm::new_from_slice(&aes_key_bytes).unwrap();
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, aes_ciphertext)
        .map_err(|_| "AES-GCM decryption failed. The message was tampered with \
            or the data is corrupt (authentication tag mismatch).".to_string())
}

#[cfg(test)]
use base64::prelude::*;

#[cfg(test)]
pub fn hybrid_encrypt_b64(pub_key: &RsaPublicKey, plaintext: &[u8]) -> String {
    BASE64_STANDARD.encode(hybrid_encrypt(pub_key, plaintext))
}

#[cfg(test)]
pub fn hybrid_decrypt_b64(priv_key: &RsaPrivateKey, b64: &str) -> Result<Vec<u8>, String> {
    let data = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|e| format!("The input is not valid base64 encoding.\nMake sure you copied the entire ciphertext.\nDetails: {e}"))?;
    hybrid_decrypt(priv_key, &data)
}

pub fn key_info(priv_key: &RsaPrivateKey) -> String {
    let pub_key = priv_key.to_public_key();
    let n = pub_key.n();
    let e = pub_key.e();
    let n_bytes = n.bits().div_ceil(8);
    let fp = fingerprint(&pub_key);
    format!(
        "Algorithm: RSA-OAEP-SHA256 + AES-256-GCM (hybrid encryption)\n\
         RSA key length: {} bits\n\
         RSA modulus (n): {} bytes ({} bits)\n\
         RSA public exponent (e): {}\n\
         RSA padding: OAEP with SHA-256\n\
         Signature: RSA-PSS with SHA-256\n\
         AES key length: {} bits\n\
         AES nonce length: {} bits\n\
         Seed derivation: Argon2id(passphrase, m={} KiB, t={}, p={})\n\
         Fingerprint: {}",
        KEY_BITS,
        n_bytes,
        n.bits(),
        e,
        AES_KEY_LEN * 8,
        AES_NONCE_LEN * 8,
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        fp,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(passphrase: &str, plaintext: &str) {
        let (priv_key, pub_key) = generate_keypair(passphrase);

        // Test encrypt/decrypt roundtrip
        let encrypted = hybrid_encrypt_b64(&pub_key, plaintext.as_bytes());
        let decrypted = hybrid_decrypt_b64(&priv_key, &encrypted).unwrap();
        assert_eq!(plaintext.as_bytes(), &decrypted[..]);

        // Test sign/verify roundtrip
        let ciphertext_raw = hybrid_encrypt(&pub_key, plaintext.as_bytes());
        let sig = sign(&priv_key, &ciphertext_raw);
        assert!(verify(&pub_key, &ciphertext_raw, &sig).is_ok());

        // Test fingerprint is stable
        let fp1 = fingerprint(&pub_key);
        let fp2 = fingerprint(&pub_key);
        assert_eq!(fp1, fp2);
        assert!(fp1.contains(":"));
    }

    #[test]
    fn test_roundtrip_1() {
        roundtrip(
            "correct horse battery staple",
            "Lorem ipsum dolor sit amet, consectetur adipiscing elit.",
        );
    }

    #[test]
    fn test_roundtrip_2() {
        roundtrip(
            "Tr0ub4dor&3",
            "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
        );
    }

    #[test]
    fn test_roundtrip_3() {
        roundtrip(
            "P@ssw0rd!2024#xYz",
            "Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat.",
        );
    }

    #[test]
    fn test_roundtrip_4() {
        roundtrip(
            "quantum-fox-leaps-9",
            "Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur.",
        );
    }

    #[test]
    fn test_roundtrip_5() {
        roundtrip(
            "5uP3r$ecretPhr@se!",
            "Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.",
        );
    }

    #[test]
    fn test_roundtrip_6() {
        roundtrip(
            "winter-solstice-2025-aurora",
            "Curabitur pretium tincidunt lacus. Nulla gravida orci a odio. Nullam varius, turpis et commodo pharetra.",
        );
    }

    #[test]
    fn test_roundtrip_7() {
        roundtrip(
            "м0й-пар0ль-кириллица",
            "Fusce dapibus, tellus ac cursus commodo, tortor mauris condimentum nibh, ut fermentum massa justo sit amet risus.",
        );
    }

    #[test]
    fn test_roundtrip_8() {
        roundtrip(
            "日本語パスフレーズ123",
            "Praesent commodo cursus magna, vel scelerisque nisl consectetur et. Vivamus sagittis lacus vel augue laoreet rutrum faucibus dolor auctor.",
        );
    }

    #[test]
    fn test_roundtrip_9() {
        roundtrip(
            "kebab-alpha-7-bravo-tango",
            "Aenean lacinia bibendum nulla sed consectetur. Donec sed odio dui. Maecenas sed diam eget risus varius blandit sit amet non magna. Integer posuere erat a ante venenatis dapibus posuere velit aliquet.",
        );
    }

    #[test]
    fn test_roundtrip_10() {
        roundtrip(
            "xK9#mL2$vQ7@nR4!",
            "Morbi leo risus, porta ac consectetur ac, vestibulum at eros. Nullam quis risus eget urna mollis ornare vel eu leo. Cum sociis natoque penatibus et magnis dis parturient montes, nascetur ridiculus mus. Cras mattis consectetur purus sit amet fermentum.",
        );
    }
}
