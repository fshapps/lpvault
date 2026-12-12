use aes::Aes256;
use aes_gcm::{
    aead::{Aead, KeyInit as GcmKeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use cipher::{
    block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit,
};
use rand::{rngs::OsRng, RngCore};
use rsa::{
    pkcs1::DecodeRsaPrivateKey,
    pkcs8::DecodePrivateKey,
    Oaep, RsaPrivateKey,
};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::crypto::kdf::{DecryptionKey, KEY_LEN};
use crate::error::{LpError, Result};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
#[cfg(test)]
type Aes256EcbEnc = ecb::Encryptor<Aes256>;
type Aes256EcbDec = ecb::Decryptor<Aes256>;

const PRIVATE_KEY_START: &str = "LastPassPrivateKey<";
const PRIVATE_KEY_END: &str = ">LastPassPrivateKey";

/// Decrypt a binary field from a LastPass vault blob (`ACCT`, `SHAR`, `ATTA`, etc.).
///
/// Supports:
/// - Empty field -> empty plaintext
/// - LastPass 2026 binary AES-256-GCM: `'#'` + 12-byte nonce + ciphertext + 16-byte tag (`len >= 29`)
/// - Legacy/explicit `!gcm|<b64-nonce>|<b64-ct+tag>`
/// - AES-256-CBC: `'!'` + 16-byte IV + PKCS#7-padded ciphertext (`len >= 33 && len % 16 == 1`)
/// - Legacy AES-256-ECB: PKCS#7-padded ciphertext (`len % 16 == 0`)
pub fn decrypt_blob_field(ciphertext: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }

    if ciphertext.starts_with(b"!gcm|") {
        let text = std::str::from_utf8(ciphertext)
            .map_err(|e| LpError::Crypto(format!("invalid UTF-8 in GCM field: {e}")))?;
        return decrypt_form_gcm_b64(text, key);
    }

    // LastPass 2026 binary AES-256-GCM layout: '#' || 12-byte nonce || ciphertext || 16-byte tag.
    if ciphertext.len() >= 1 + 12 + 16 && ciphertext[0] == b'#' {
        let nonce = &ciphertext[1..13];
        let body = &ciphertext[13..];
        match decrypt_aes_gcm(body, key, nonce, b"") {
            Ok(pt) => return Ok(pt),
            Err(gcm_err) => {
                // Rare legacy ECB ciphertext might coincidentally begin with 0x23 ('#').
                if ciphertext.len().is_multiple_of(16) {
                    if let Ok(pt) = decrypt_aes_ecb(ciphertext, key) {
                        return Ok(pt);
                    }
                }
                return Err(gcm_err);
            }
        }
    }

    if uses_binary_cbc(ciphertext) {
        let iv = &ciphertext[1..17];
        let body = &ciphertext[17..];
        return decrypt_aes_cbc(body, key, iv);
    }

    if ciphertext.len().is_multiple_of(16) {
        return decrypt_aes_ecb(ciphertext, key);
    }

    Err(LpError::Crypto(format!(
        "unrecognized LastPass ciphertext layout (len={})",
        ciphertext.len()
    )))
}

fn uses_binary_cbc(ciphertext: &[u8]) -> bool {
    ciphertext.len() >= 33 && ciphertext.len() % 16 == 1 && ciphertext[0] == b'!'
}

/// Encrypt a field into LastPass's binary AES-256-CBC format (`'!' || 16-byte IV || ciphertext`).
pub fn encrypt_blob_cbc(plaintext: &[u8], key: &[u8; KEY_LEN]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    encrypt_blob_cbc_with_iv(plaintext, key, &iv)
}

/// Deterministic helper (also used in tests) to encrypt into `'!' || IV || ciphertext`.
pub fn encrypt_blob_cbc_with_iv(plaintext: &[u8], key: &[u8; KEY_LEN], iv: &[u8; 16]) -> Vec<u8> {
    let ct = Aes256CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(1 + 16 + ct.len());
    out.push(b'!');
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

/// Encrypt a field in LastPass's base64 form format (`!{b64(iv)}|{b64(ct)}`) used by `show_website.php`.
pub fn encrypt_form_cbc_b64(plaintext: &[u8], key: &[u8; KEY_LEN]) -> String {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let ct = Aes256CbcEnc::new(key.into(), (&iv).into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    format!("!{}|{}", BASE64.encode(iv), BASE64.encode(ct))
}

/// Decrypt a LastPass base64 form field (`!{b64(iv)}|{b64(ct)}`, `#{b64(nonce)}|{b64(ct)}`, or `!gcm|...`).
pub fn decrypt_form_cbc_b64(encoded: &str, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    if encoded.starts_with("!gcm|") {
        return decrypt_form_gcm_b64(encoded, key);
    }
    if let Some(rest) = encoded.strip_prefix('#') {
        let (nonce_b64, ct_b64) = rest
            .split_once('|')
            .ok_or_else(|| LpError::Crypto("missing '|' delimiter in base64 GCM field".into()))?;
        let nonce = BASE64
            .decode(nonce_b64)
            .map_err(|e| LpError::Crypto(format!("invalid base64 GCM nonce: {e}")))?;
        let ct = BASE64
            .decode(ct_b64)
            .map_err(|e| LpError::Crypto(format!("invalid base64 GCM ciphertext: {e}")))?;
        return decrypt_aes_gcm(&ct, key, &nonce, b"");
    }
    if let Some(rest) = encoded.strip_prefix('!') {
        let (iv_b64, ct_b64) = rest
            .split_once('|')
            .ok_or_else(|| LpError::Crypto("missing '|' delimiter in base64 CBC field".into()))?;
        let iv = BASE64
            .decode(iv_b64)
            .map_err(|e| LpError::Crypto(format!("invalid base64 IV: {e}")))?;
        let ct = BASE64
            .decode(ct_b64)
            .map_err(|e| LpError::Crypto(format!("invalid base64 ciphertext: {e}")))?;
        if iv.len() != 16 {
            return Err(LpError::Crypto(format!(
                "invalid CBC IV length {}, expected 16",
                iv.len()
            )));
        }
        return decrypt_aes_cbc(&ct, key, &iv);
    }

    // Legacy base64 ECB fallback
    let ct = BASE64
        .decode(encoded)
        .map_err(|e| LpError::Crypto(format!("invalid base64 ECB ciphertext: {e}")))?;
    decrypt_aes_ecb(&ct, key)
}

fn decrypt_form_gcm_b64(encoded: &str, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let rest = encoded
        .strip_prefix("!gcm|")
        .ok_or_else(|| LpError::Crypto("missing '!gcm|' prefix".into()))?;
    let (nonce_b64, ct_b64) = rest
        .split_once('|')
        .ok_or_else(|| LpError::Crypto("missing '|' delimiter in GCM field".into()))?;
    let nonce = BASE64
        .decode(nonce_b64)
        .map_err(|e| LpError::Crypto(format!("invalid base64 GCM nonce: {e}")))?;
    let ct = BASE64
        .decode(ct_b64)
        .map_err(|e| LpError::Crypto(format!("invalid base64 GCM ciphertext: {e}")))?;
    decrypt_aes_gcm(&ct, key, &nonce, b"")
}

/// Encrypt data using AES-256-GCM with random 96-bit nonce and optional associated data (AAD).
/// Returns `(nonce_12_bytes, ciphertext_with_tag)`.
pub fn encrypt_aes_gcm(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<([u8; 12], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| LpError::Crypto(format!("AES-GCM key init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| LpError::Crypto(format!("AES-GCM encrypt failed: {e}")))?;
    Ok((nonce_bytes, ct))
}

/// Decrypt data using AES-256-GCM with 96-bit nonce and optional associated data (AAD).
pub fn decrypt_aes_gcm(
    ciphertext: &[u8],
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        return Err(LpError::Crypto(format!(
            "invalid AES-GCM nonce length {}, expected 12",
            nonce.len()
        )));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| LpError::Crypto(format!("AES-GCM key init failed: {e}")))?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| LpError::Crypto("AES-GCM authentication failed (wrong key or tampered data)".into()))
}

fn decrypt_aes_cbc(ciphertext: &[u8], key: &[u8; KEY_LEN], iv: &[u8]) -> Result<Vec<u8>> {
    if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(LpError::Crypto("invalid AES-CBC block or IV size".into()));
    }
    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| LpError::Crypto("AES-CBC decryption/padding failed".into()))
}

fn decrypt_aes_ecb(ciphertext: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(LpError::Crypto("invalid AES-ECB block size".into()));
    }
    Aes256EcbDec::new(key.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| LpError::Crypto("AES-ECB decryption/padding failed".into()))
}

/// Encrypt raw bytes with legacy AES-256-ECB (used exclusively in test fixtures).
#[cfg(test)]
pub(crate) fn encrypt_aes_ecb_for_test(plaintext: &[u8], key: &[u8; KEY_LEN]) -> Vec<u8> {
    Aes256EcbEnc::new(key.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

/// Decrypted LastPass RSA private key used to unwrap `SHAR` (Shared Folder) symmetric keys.
#[derive(Clone)]
pub struct PrivateKey {
    inner: RsaPrivateKey,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    /// Decrypt LastPass's `privatekeyenc` string returned by `login.php`.
    ///
    /// Supports all LastPass `privatekeyenc` encodings (matching `lastpass-cli/cipher.c`):
    /// - v2 AES-256-CBC: `!{b64(iv)}|{b64(ct)}`
    /// - v3 AES-256-GCM: `#{b64(nonce)}|{b64(ct+tag)}` (or `!gcm|...`)
    /// - v1 legacy hex: hex-encoded AES-256-CBC ciphertext with `iv = decryption_key[0..16]`
    ///
    /// In all cases, the plaintext wraps PKCS#8 DER hex inside
    /// `LastPassPrivateKey<hex(pkcs8_der)>LastPassPrivateKey`.
    pub fn from_lastpass_enc(private_key_enc: &str, key: &DecryptionKey) -> Result<Self> {
        let trimmed = private_key_enc.trim();
        let decrypted = if trimmed.starts_with('!') || trimmed.starts_with('#') {
            Zeroizing::new(decrypt_form_cbc_b64(trimmed, key.as_bytes())?)
        } else {
            let encrypted = hex::decode(trimmed)
                .map_err(|e| LpError::Crypto(format!("invalid hex in privatekeyenc: {e}")))?;
            let iv = &key.as_bytes()[..16];
            Zeroizing::new(decrypt_aes_cbc(&encrypted, key.as_bytes(), iv)?)
        };

        let text = std::str::from_utf8(&decrypted)
            .map_err(|e| LpError::Crypto(format!("decrypted private key is not UTF-8: {e}")))?;

        let start = text
            .find(PRIVATE_KEY_START)
            .ok_or_else(|| LpError::Crypto("missing LastPassPrivateKey header".into()))?
            + PRIVATE_KEY_START.len();
        let end = text[start..]
            .find(PRIVATE_KEY_END)
            .ok_or_else(|| LpError::Crypto("missing LastPassPrivateKey footer".into()))?
            + start;

        let der = Zeroizing::new(
            hex::decode(&text[start..end])
                .map_err(|e| LpError::Crypto(format!("invalid DER hex in private key: {e}")))?,
        );

        let inner = RsaPrivateKey::from_pkcs8_der(&der)
            .or_else(|_| RsaPrivateKey::from_pkcs1_der(&der))
            .map_err(|e| LpError::Crypto(format!("failed to parse RSA private key DER: {e}")))?;

        Ok(Self { inner })
    }

    /// Construct directly from an [`RsaPrivateKey`] (for synthetic vaults / tests).
    pub fn from_rsa(inner: RsaPrivateKey) -> Self {
        Self { inner }
    }

    /// Unwrap an RSA-OAEP-SHA1 encrypted shared folder key from a `SHAR` chunk.
    pub fn decrypt_share_key(&self, encrypted_share_key_hex: &str) -> Result<[u8; KEY_LEN]> {
        let encrypted = hex::decode(encrypted_share_key_hex.trim())
            .map_err(|e| LpError::Crypto(format!("invalid hex in share key: {e}")))?;

        let raw = Zeroizing::new(
            self.inner
                .decrypt(Oaep::new::<Sha1>(), &encrypted)
                .map_err(|e| LpError::Crypto(format!("RSA-OAEP share key decrypt failed: {e}")))?,
        );

        let mut out = [0u8; KEY_LEN];
        if raw.len() == KEY_LEN {
            out.copy_from_slice(&raw);
            return Ok(out);
        }
        // LastPass typically RSA-encrypts the 64-byte ASCII hex representation of the 32-byte key.
        if raw.len() == KEY_LEN * 2 {
            let decoded = Zeroizing::new(
                hex::decode(raw.as_slice())
                    .map_err(|e| LpError::Crypto(format!("invalid hex inside share key: {e}")))?,
            );
            if decoded.len() == KEY_LEN {
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }

        Err(LpError::Crypto(format!(
            "unexpected decrypted share key length: {}",
            raw.len()
        )))
    }

    /// Wrap a PKCS#8 DER RSA private key into LastPass's `privatekeyenc` hex format (used in tests/demo).
    pub fn encrypt_to_lastpass_enc(pkcs8_der: &[u8], key: &DecryptionKey) -> String {
        let wrapped = format!(
            "{PRIVATE_KEY_START}{}{PRIVATE_KEY_END}",
            hex::encode(pkcs8_der)
        );
        let iv = &key.as_bytes()[..16];
        let ct = Aes256CbcEnc::new(key.as_bytes().into(), iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(wrapped.as_bytes());
        hex::encode(ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;

    #[test]
    fn cbc_blob_roundtrip() {
        let key = [0x42u8; KEY_LEN];
        let msg = b"Example password without folder";
        let ct = encrypt_blob_cbc(msg, &key);
        assert_eq!(ct[0], b'!');
        assert_eq!(ct.len() % 16, 1);
        let pt = decrypt_blob_field(&ct, &key).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn legacy_ecb_blob_decrypt() {
        let key = [0x11u8; KEY_LEN];
        let msg = b"Legacy LastPass entry from 2011";
        let ct = encrypt_aes_ecb_for_test(msg, &key);
        let pt = decrypt_blob_field(&ct, &key).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn form_cbc_b64_roundtrip() {
        let key = [0x7au8; KEY_LEN];
        let encoded = encrypt_form_cbc_b64(b"correct horse battery staple", &key);
        assert!(encoded.starts_with('!'));
        assert!(encoded.contains('|'));
        let pt = decrypt_form_cbc_b64(&encoded, &key).unwrap();
        assert_eq!(pt, b"correct horse battery staple");
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper_rejection() {
        let key = [0x99u8; KEY_LEN];
        let aad = b"lpvault-v1-header";
        let (nonce, mut ct) = encrypt_aes_gcm(b"top secret vault", &key, aad).unwrap();

        let pt = decrypt_aes_gcm(&ct, &key, &nonce, aad).unwrap();
        assert_eq!(pt, b"top secret vault");

        // Wrong AAD must fail
        assert!(decrypt_aes_gcm(&ct, &key, &nonce, b"wrong-aad").is_err());

        // Flipped ciphertext bit must fail
        ct[0] ^= 0x01;
        assert!(decrypt_aes_gcm(&ct, &key, &nonce, aad).is_err());
    }

    #[test]
    fn gcm_blob_field_decrypt() {
        let key = [0x33u8; KEY_LEN];
        let (nonce, ct) = encrypt_aes_gcm(b"modern-gcm-secret", &key, b"").unwrap();
        let encoded = format!("!gcm|{}|{}", BASE64.encode(nonce), BASE64.encode(&ct));
        let pt = decrypt_blob_field(encoded.as_bytes(), &key).unwrap();
        assert_eq!(pt, b"modern-gcm-secret");

        // LastPass 2026 '#' binary GCM format: '#' || 12-byte nonce || ciphertext || 16-byte tag
        let mut binary_gcm = Vec::with_capacity(1 + 12 + ct.len());
        binary_gcm.push(b'#');
        binary_gcm.extend_from_slice(&nonce);
        binary_gcm.extend_from_slice(&ct);
        assert_eq!(decrypt_blob_field(&binary_gcm, &key).unwrap(), b"modern-gcm-secret");

        // LastPass 2026 '#' base64 form GCM format
        let form_gcm = format!("#{}|{}", BASE64.encode(nonce), BASE64.encode(&ct));
        assert_eq!(decrypt_form_cbc_b64(&form_gcm, &key).unwrap(), b"modern-gcm-secret");
    }

    #[test]
    fn rsa_private_key_and_share_key_roundtrip() {
        let mut rng = OsRng;
        let rsa_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pkcs8 = rsa_key.to_pkcs8_der().unwrap();
        let dk = DecryptionKey::from_raw([0x55u8; KEY_LEN]);

        // v1 legacy hex format
        let privatekeyenc_v1 = PrivateKey::encrypt_to_lastpass_enc(pkcs8.as_bytes(), &dk);
        let unwrapped_v1 = PrivateKey::from_lastpass_enc(&privatekeyenc_v1, &dk).unwrap();

        // v2 CBC base64 marker format (!b64(iv)|b64(ct))
        let wrapped = format!(
            "{PRIVATE_KEY_START}{}{PRIVATE_KEY_END}",
            hex::encode(pkcs8.as_bytes())
        );
        let privatekeyenc_v2 = encrypt_form_cbc_b64(wrapped.as_bytes(), dk.as_bytes());
        let unwrapped_v2 = PrivateKey::from_lastpass_enc(&privatekeyenc_v2, &dk).unwrap();

        // v3 GCM base64 marker format (#b64(nonce)|b64(ct+tag))
        let (nonce, ct) = encrypt_aes_gcm(wrapped.as_bytes(), dk.as_bytes(), b"").unwrap();
        let privatekeyenc_v3 = format!("#{}|{}", BASE64.encode(nonce), BASE64.encode(&ct));
        let unwrapped_v3 = PrivateKey::from_lastpass_enc(&privatekeyenc_v3, &dk).unwrap();

        let share_key = [0xab; KEY_LEN];
        let share_key_hex = hex::encode(share_key);
        let encrypted_share = rsa_key
            .to_public_key()
            .encrypt(&mut rng, Oaep::new::<Sha1>(), share_key_hex.as_bytes())
            .unwrap();
        let encrypted_share_hex = hex::encode(encrypted_share);

        for unwrapped in [unwrapped_v1, unwrapped_v2, unwrapped_v3] {
            let decrypted_share = unwrapped.decrypt_share_key(&encrypted_share_hex).unwrap();
            assert_eq!(decrypted_share, share_key);
        }
    }
}
