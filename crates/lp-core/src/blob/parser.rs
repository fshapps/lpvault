use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use zeroize::Zeroizing;

use crate::blob::models::{Account, Attachment, CustomField, ItemKind, SharedFolder, Vault};
use crate::blob::note_parser::parse_structured_note;
use crate::crypto::{
    cipher::{decrypt_blob_field, decrypt_form_cbc_b64, PrivateKey},
    kdf::{DecryptionKey, KEY_LEN},
};
use crate::error::{LpError, Result};
use crate::secret::SecretString;

/// A single raw LastPass binary blob chunk (`4-byte tag + u32 BE length + payload`).
#[derive(Debug, Clone, Copy)]
struct Chunk<'a> {
    tag: &'a [u8; 4],
    data: &'a [u8],
}

fn read_chunk(buf: &[u8]) -> Result<Option<(Chunk<'_>, &[u8])>> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.len() < 8 {
        return Err(LpError::BlobParse(format!(
            "truncated chunk header ({} bytes remaining)",
            buf.len()
        )));
    }
    let tag: &[u8; 4] = buf[..4].try_into().unwrap();
    let len = u32::from_be_bytes(buf[4..8].try_into().unwrap()) as usize;
    let rest = &buf[8..];
    if len > rest.len() {
        return Err(LpError::BlobParse(format!(
            "chunk {:?} declares {} bytes, only {} available",
            std::str::from_utf8(tag).unwrap_or("????"),
            len,
            rest.len()
        )));
    }
    let (data, tail) = rest.split_at(len);
    Ok(Some((Chunk { tag, data }, tail)))
}

fn read_items(mut buf: &[u8]) -> Result<Vec<&[u8]>> {
    let mut items = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 4 {
            return Err(LpError::BlobParse("truncated item length prefix".into()));
        }
        let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
        buf = &buf[4..];
        if len > buf.len() {
            return Err(LpError::BlobParse(format!(
                "item declares {} bytes, only {} available",
                len,
                buf.len()
            )));
        }
        let (item, rest) = buf.split_at(len);
        items.push(item);
        buf = rest;
    }
    Ok(items)
}

fn item_str(items: &[&[u8]], idx: usize) -> String {
    items
        .get(idx)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

fn item_decrypt_string(items: &[&[u8]], idx: usize, key: &[u8; KEY_LEN]) -> Result<String> {
    let Some(raw) = items.get(idx) else {
        return Ok(String::new());
    };
    if raw.is_empty() {
        return Ok(String::new());
    }
    let pt = Zeroizing::new(decrypt_blob_field(raw, key)?);
    Ok(String::from_utf8_lossy(&pt).into_owned())
}

fn item_decrypt_secret(items: &[&[u8]], idx: usize, key: &[u8; KEY_LEN]) -> Result<SecretString> {
    let Some(raw) = items.get(idx) else {
        return Ok(SecretString::default());
    };
    if raw.is_empty() {
        return Ok(SecretString::default());
    }
    let pt = Zeroizing::new(decrypt_blob_field(raw, key)?);
    Ok(SecretString::new(String::from_utf8_lossy(&pt).into_owned()))
}

fn decode_url_field(raw: &[u8], key: &[u8; KEY_LEN]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    // Modern accounts with `url_encryption_enabled` store encrypted URLs starting with '!' or '#'.
    if (raw[0] == b'!' || raw[0] == b'#') && raw.len() >= 29 {
        if let Ok(pt) = decrypt_blob_field(raw, key) {
            if let Ok(s) = String::from_utf8(pt) {
                return s;
            }
        }
    }
    // Standard LastPass blobs hex-encode account URLs (e.g. "68747470733a2f2f...").
    if let Ok(hex_str) = std::str::from_utf8(raw) {
        if hex_str.len().is_multiple_of(2) && hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(decoded) = hex::decode(hex_str) {
                if let Ok(s) = String::from_utf8(decoded) {
                    return s;
                }
            }
        }
        return hex_str.to_string();
    }
    String::from_utf8_lossy(raw).into_owned()
}

#[derive(Debug, Clone, Copy)]
enum ShareContext {
    Personal,
    Active(usize),
    Skipped,
}

/// Parse and decrypt a LastPass binary vault blob downloaded from `getaccts.php`.
pub fn parse_vault_blob(
    blob_bytes: &[u8],
    decryption_key: &DecryptionKey,
    private_key: Option<&PrivateKey>,
) -> Result<Vault> {
    let mut vault = Vault::default();
    let mut saw_version = false;
    let mut share_ctx = ShareContext::Personal;

    let mut cursor = blob_bytes;
    while let Some((chunk, rest)) = read_chunk(cursor)? {
        cursor = rest;
        match chunk.tag {
            b"LPAV" => {
                let s = std::str::from_utf8(chunk.data)
                    .map_err(|e| LpError::BlobParse(format!("invalid LPAV UTF-8: {e}")))?;
                vault.version = s
                    .trim()
                    .parse::<u64>()
                    .map_err(|e| LpError::BlobParse(format!("invalid LPAV version '{s}': {e}")))?;
                saw_version = true;
            }
            b"LOCL" => {
                vault.local_version = true;
            }
            b"SHAR" => {
                match parse_share_chunk(chunk.data, decryption_key, private_key) {
                    Ok(share) => {
                        vault.shares.push(share);
                        share_ctx = ShareContext::Active(vault.shares.len() - 1);
                    }
                    Err(err) => {
                        tracing::warn!("skipping undecryptable SHAR chunk and its accounts: {err}");
                        share_ctx = ShareContext::Skipped;
                    }
                }
            }
            b"ACCT" => {
                let (key, share_id, share_name) = match share_ctx {
                    ShareContext::Active(idx) => {
                        let s = &vault.shares[idx];
                        (&s.key, Some(s.id.clone()), Some(s.name.clone()))
                    }
                    ShareContext::Personal => (decryption_key.as_bytes(), None, None),
                    ShareContext::Skipped => continue,
                };
                let account = parse_account_chunk(chunk.data, key, share_id, share_name)?;
                // Skip LastPass's empty folder placeholder entries (`url == "http://group"`).
                if account.url != "http://group" {
                    vault.accounts.push(account);
                }
            }
            b"ACFL" | b"ACOF" => {
                if let Some(last_acc) = vault.accounts.last_mut() {
                    let key = match &last_acc.share_id {
                        Some(sid) => vault
                            .shares
                            .iter()
                            .find(|s| &s.id == sid)
                            .map(|s| &s.key)
                            .unwrap_or_else(|| decryption_key.as_bytes()),
                        None => decryption_key.as_bytes(),
                    };
                    if let Ok(field) = parse_custom_field_chunk(chunk.data, key) {
                        last_acc.custom_fields.push(field);
                    }
                }
            }
            b"ATTA" => {
                if let Ok(att) = parse_attachment_chunk(chunk.data, &vault.accounts) {
                    if let Some(parent) = vault
                        .accounts
                        .iter_mut()
                        .find(|a| a.id == att.parent_id)
                    {
                        parent.attachments.push(att);
                    }
                }
            }
            _ => {
                // Unknown or metadata chunks (ATVR, ENCU, CBCU, BBTE, EQDN, etc.) are safely ignored.
            }
        }
    }

    if !saw_version {
        return Err(LpError::BlobParse(
            "vault blob missing required LPAV version chunk".into(),
        ));
    }

    Ok(vault)
}

fn decrypt_symmetric_share_key(
    sym_key_bytes: &[u8],
    decryption_key: &DecryptionKey,
) -> Result<[u8; KEY_LEN]> {
    let dec = Zeroizing::new(decrypt_blob_field(sym_key_bytes, decryption_key.as_bytes())?);
    if dec.len() == KEY_LEN {
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&dec);
        Ok(k)
    } else if dec.len() == KEY_LEN * 2 {
        let raw = hex::decode(dec.as_slice())
            .map_err(|e| LpError::Crypto(format!("invalid hex in symmetric share key: {e}")))?;
        raw.try_into()
            .map_err(|_| LpError::Crypto("invalid symmetric share key length".into()))
    } else {
        Err(LpError::Crypto("unexpected symmetric share key size".into()))
    }
}

fn parse_share_chunk(
    data: &[u8],
    decryption_key: &DecryptionKey,
    private_key: Option<&PrivateKey>,
) -> Result<SharedFolder> {
    let items = read_items(data)?;
    let id = item_str(&items, 0);
    let rsa_enc_key_hex = item_str(&items, 1);
    let enc_name_raw = items.get(2).copied().unwrap_or(&[]);
    let readonly = item_str(&items, 3) == "1";
    let can_administer = item_str(&items, 4) == "1";

    // Match `lastpass-cli/blob.c::share_parse`: unwrap the RSA-encrypted share key in field 1
    // first. Real LastPass SHAR chunks often carry non-key metadata in later fields (e.g. field 6),
    // so only fall back to symmetric field 6 if RSA decryption is unavailable or fails.
    let share_key = if let Some(pk) = private_key.filter(|_| !rsa_enc_key_hex.trim().is_empty()) {
        match pk.decrypt_share_key(&rsa_enc_key_hex) {
            Ok(k) => k,
            Err(rsa_err) => {
                if let Some(sym_bytes) = items.get(6).filter(|b| !b.is_empty()) {
                    decrypt_symmetric_share_key(sym_bytes, decryption_key).map_err(|_| {
                        LpError::Crypto(format!("SHAR {id} RSA decrypt failed: {rsa_err}"))
                    })?
                } else {
                    return Err(LpError::Crypto(format!(
                        "SHAR {id} RSA decrypt failed: {rsa_err}"
                    )));
                }
            }
        }
    } else if let Some(sym_bytes) = items.get(6).filter(|b| !b.is_empty()) {
        decrypt_symmetric_share_key(sym_bytes, decryption_key)?
    } else {
        return Err(LpError::Crypto(format!(
            "SHAR {id} encountered without RSA private key"
        )));
    };

    // SHAR folder name is base64-encoded ciphertext encrypted with the share key
    // (supports `!b64(iv)|b64(ct)` CBC, `#b64(nonce)|b64(ct+tag)` GCM, and legacy base64 ECB).
    let name = if enc_name_raw.is_empty() {
        format!("Shared-{id}")
    } else if let Ok(text) = std::str::from_utf8(enc_name_raw) {
        let trimmed = text.trim();
        if let Ok(pt) = decrypt_form_cbc_b64(trimmed, &share_key) {
            String::from_utf8_lossy(&pt).into_owned()
        } else if let Ok(raw_ct) = BASE64.decode(trimmed) {
            let pt = decrypt_blob_field(&raw_ct, &share_key)?;
            String::from_utf8_lossy(&pt).into_owned()
        } else {
            let pt = decrypt_blob_field(enc_name_raw, &share_key)?;
            String::from_utf8_lossy(&pt).into_owned()
        }
    } else {
        let pt = decrypt_blob_field(enc_name_raw, &share_key)?;
        String::from_utf8_lossy(&pt).into_owned()
    };

    Ok(SharedFolder {
        id,
        name,
        key: share_key,
        readonly,
        can_administer,
    })
}

fn parse_account_chunk(
    data: &[u8],
    key: &[u8; KEY_LEN],
    share_id: Option<String>,
    share_name: Option<String>,
) -> Result<Account> {
    let items = read_items(data)?;
    if items.len() < 9 {
        return Err(LpError::BlobParse(format!(
            "ACCT chunk has only {} items, expected at least 9",
            items.len()
        )));
    }

    let id = item_str(&items, 0);
    let mut name = item_decrypt_string(&items, 1, key)?;
    if name.as_bytes().first() == Some(&16u8) {
        name.clear();
    }
    let mut group = item_decrypt_string(&items, 2, key)?;
    if group.as_bytes().first() == Some(&16u8) {
        group.clear();
    }
    let url = decode_url_field(items[3], key);
    let note = item_decrypt_secret(&items, 4, key)?;
    let favorite = item_str(&items, 5) == "1";
    let username = item_decrypt_string(&items, 7, key)?;
    let password = item_decrypt_secret(&items, 8, key)?;
    let pw_protect = item_str(&items, 9) == "1";
    let is_secure_note = item_str(&items, 11) == "1" || url == "http://sn";
    let last_touch = item_str(&items, 12);
    let attach_key_raw = item_decrypt_secret(&items, 26, key).ok().filter(|s| !s.is_empty());
    let note_type = item_decrypt_string(&items, 29, key).unwrap_or_default();
    let last_modified_gmt = item_str(&items, 31);
    let created_gmt = item_str(&items, 34);
    let totp_secret = item_decrypt_secret(&items, 36, key)
        .ok()
        .filter(|s| !s.is_empty());

    let kind = if is_secure_note {
        if !note_type.is_empty() {
            ItemKind::from_note_type(&note_type)
        } else {
            parse_structured_note(note.expose()).item_kind()
        }
    } else {
        ItemKind::Login
    };

    Ok(Account {
        id,
        name,
        group,
        url,
        username,
        password,
        note,
        totp_secret,
        favorite,
        pw_protect,
        is_secure_note,
        note_type,
        kind,
        share_id,
        share_name,
        last_touch,
        last_modified_gmt,
        created_gmt,
        attach_key: attach_key_raw,
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    })
}

fn parse_custom_field_chunk(data: &[u8], key: &[u8; KEY_LEN]) -> Result<CustomField> {
    let items = read_items(data)?;
    let name = item_str(&items, 0);
    let field_type = item_str(&items, 1);
    let value = match field_type.as_str() {
        "email" | "tel" | "text" | "password" | "textarea" => item_decrypt_secret(&items, 2, key)?,
        _ => SecretString::new(item_str(&items, 2)),
    };
    let checked = item_str(&items, 3) == "1";
    Ok(CustomField {
        name,
        field_type,
        value,
        checked,
    })
}

fn parse_attachment_chunk(data: &[u8], accounts: &[Account]) -> Result<Attachment> {
    let items = read_items(data)?;
    let id = item_str(&items, 0);
    let parent_id = item_str(&items, 1);
    let mime_type = item_str(&items, 2);
    let storage_key = item_str(&items, 3);
    let size = item_str(&items, 4).parse::<u64>().unwrap_or(0);
    let raw_filename = item_str(&items, 5);

    let filename = accounts
        .iter()
        .find(|a| a.id == parent_id)
        .and_then(|a| a.attach_key.as_ref())
        .and_then(|ak| hex::decode(ak.expose().trim()).ok())
        .and_then(|key_bytes| <[u8; KEY_LEN]>::try_from(key_bytes).ok())
        .and_then(|k| decrypt_form_cbc_b64(&raw_filename, &k).ok())
        .map(|pt| String::from_utf8_lossy(&pt).into_owned())
        .unwrap_or(raw_filename);

    Ok(Attachment {
        id,
        parent_id,
        mime_type,
        storage_key,
        size,
        filename,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::demo::{build_demo_vault_blob, DEMO_EMAIL, DEMO_ITERATIONS, DEMO_PASSWORD};

    #[test]
    fn parses_synthetic_encrypted_demo_blob_including_shares_and_totp() {
        let dk = DecryptionKey::derive(DEMO_EMAIL, DEMO_PASSWORD, DEMO_ITERATIONS).unwrap();
        let (blob, private_key) = build_demo_vault_blob(&dk);
        let vault = parse_vault_blob(&blob, &dk, Some(&private_key)).unwrap();

        assert_eq!(vault.version, 42);
        assert_eq!(vault.shares.len(), 2);
        assert_eq!(vault.shares[0].name, "Shared-Engineering");
        assert!(!vault.shares[0].readonly);
        assert_eq!(vault.shares[1].name, "Shared-Finance");
        assert!(vault.shares[1].readonly);
        assert_eq!(vault.writable_shares().len(), 1);
        assert!(vault.accounts.len() >= 9);

        let github = vault
            .accounts
            .iter()
            .find(|a| a.name == "GitHub")
            .expect("GitHub account present");
        assert_eq!(github.username, "ada@lovelace.dev");
        assert!(github.favorite);
        assert!(github.totp_secret.is_some());
        assert!(!vault.is_account_readonly(github));

        let shared_prod = vault
            .accounts
            .iter()
            .find(|a| a.name == "Production Postgres")
            .expect("Shared account present");
        assert_eq!(shared_prod.share_name.as_deref(), Some("Shared-Engineering"));
        assert!(!vault.is_account_readonly(shared_prod));

        let shared_ro = vault
            .accounts
            .iter()
            .find(|a| a.name == "Expense Portal (View Only)")
            .expect("Read-only shared account present");
        assert_eq!(shared_ro.share_name.as_deref(), Some("Shared-Finance"));
        assert!(vault.is_account_readonly(shared_ro));

        let card = vault
            .accounts
            .iter()
            .find(|a| a.kind == ItemKind::PaymentCard)
            .expect("Payment card present");
        assert!(card.is_secure_note);
    }

    #[test]
    fn rejects_truncated_blob() {
        let dk = DecryptionKey::from_raw([1u8; KEY_LEN]);
        let bad = b"LPAV\x00\x00\x00\x10short";
        assert!(parse_vault_blob(bad, &dk, None).is_err());
    }
}
