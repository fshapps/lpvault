use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use directories::ProjectDirs;
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{
    cipher::{decrypt_aes_gcm, encrypt_aes_gcm},
    kdf::{DecryptionKey, KEY_LEN},
};
use crate::error::{LpError, Result};

const CACHE_MAGIC: &[u8; 4] = b"LPV1";
const HKDF_INFO: &[u8] = b"lpvault-local-cache-v1";

/// Unencrypted metadata header authenticated as AES-256-GCM AAD.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheHeader {
    pub username: String,
    pub iterations: u32,
    pub vault_version: u64,
    pub last_sync_epoch: u64,
    pub trusted_id: Option<String>,
}

/// Decrypted contents of the offline vault cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedVaultPayload {
    pub raw_blob: Vec<u8>,
    pub private_key_enc: Option<String>,
}

/// Manages an AES-256-GCM encrypted offline vault snapshot on disk (`0600` permissions).
#[derive(Debug, Clone)]
pub struct VaultCache {
    path: PathBuf,
}

impl VaultCache {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = ProjectDirs::from("io.github", "lpvault", "LPVault")
            .ok_or_else(|| LpError::Storage("could not resolve XDG data directory".into()))?;
        Ok(dirs.data_local_dir().join("vault_cache.bin"))
    }

    pub fn open_default() -> Result<Self> {
        Ok(Self {
            path: Self::default_path()?,
        })
    }

    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// Generate a fresh 32-char hex device trust UUID suitable for `trust.php`.
    pub fn generate_trusted_id() -> String {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    /// Read the unencrypted cache header without requiring the master password.
    pub fn read_header(&self) -> Result<Option<CacheHeader>> {
        if !self.exists() {
            return Ok(None);
        }
        let data = fs::read(&self.path)?;
        let env = parse_envelope(&data)?;
        Ok(Some(env.header))
    }

    /// Atomically write an authenticated AES-256-GCM encrypted vault snapshot with `0600` permissions.
    pub fn write(
        &self,
        decryption_key: &DecryptionKey,
        mut header: CacheHeader,
        payload: &CachedVaultPayload,
    ) -> Result<()> {
        if header.last_sync_epoch == 0 {
            header.last_sync_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
        }

        let header_json = serde_json::to_vec(&header)
            .map_err(|e| LpError::Storage(format!("failed to serialize cache header: {e}")))?;
        let payload_json = Zeroizing::new(
            serde_json::to_vec(payload)
                .map_err(|e| LpError::Storage(format!("failed to serialize cache payload: {e}")))?,
        );

        let cache_key = derive_cache_key(decryption_key)?;
        let (nonce, ciphertext) = encrypt_aes_gcm(&payload_json, &cache_key, &header_json)?;

        let mut out = Vec::with_capacity(4 + 4 + header_json.len() + 12 + ciphertext.len());
        out.extend_from_slice(CACHE_MAGIC);
        out.extend_from_slice(&(header_json.len() as u32).to_be_bytes());
        out.extend_from_slice(&header_json);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let tmp_path = self.path.with_extension("bin.tmp");
        {
            let mut file = fs::File::create(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&out)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    /// Decrypt and authenticate the offline cache using the user's [`DecryptionKey`].
    pub fn read(
        &self,
        decryption_key: &DecryptionKey,
    ) -> Result<(CacheHeader, CachedVaultPayload)> {
        let data = fs::read(&self.path)?;
        let env = parse_envelope(&data)?;
        let cache_key = derive_cache_key(decryption_key)?;
        let pt = Zeroizing::new(decrypt_aes_gcm(
            env.ciphertext,
            &cache_key,
            env.nonce,
            env.header_bytes,
        )?);
        let payload: CachedVaultPayload = serde_json::from_slice(&pt)
            .map_err(|e| LpError::Storage(format!("corrupt cached vault payload: {e}")))?;
        Ok((env.header, payload))
    }

    /// Securely delete the local cache file (e.g. on explicit Sign Out).
    pub fn clear(&self) -> Result<()> {
        if self.exists() {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

fn derive_cache_key(decryption_key: &DecryptionKey) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let hk = Hkdf::<Sha256>::new(None, decryption_key.as_bytes());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(HKDF_INFO, okm.as_mut())
        .map_err(|e| LpError::Crypto(format!("HKDF cache key derivation failed: {e}")))?;
    Ok(okm)
}

struct ParsedEnvelope<'a> {
    header: CacheHeader,
    header_bytes: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_envelope(data: &[u8]) -> Result<ParsedEnvelope<'_>> {
    if data.len() < 4 + 4 + 12 + 16 || &data[..4] != CACHE_MAGIC {
        return Err(LpError::Storage("invalid or corrupt vault cache envelope".into()));
    }
    let header_len = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
    let header_end = 8usize
        .checked_add(header_len)
        .ok_or_else(|| LpError::Storage("cache header length overflow".into()))?;
    if header_end + 12 + 16 > data.len() {
        return Err(LpError::Storage("truncated vault cache file".into()));
    }
    let header_bytes = &data[8..header_end];
    let header: CacheHeader = serde_json::from_slice(header_bytes)
        .map_err(|e| LpError::Storage(format!("invalid cache header JSON: {e}")))?;
    let nonce = &data[header_end..header_end + 12];
    let ciphertext = &data[header_end + 12..];
    Ok(ParsedEnvelope {
        header,
        header_bytes,
        nonce,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn encrypted_cache_roundtrip_permissions_and_tamper_detection() {
        let dir = tempdir().unwrap();
        let cache = VaultCache::at_path(dir.path().join("vault_cache.bin"));
        let dk = DecryptionKey::derive("alice@example.com", "master-pw", 1000).unwrap();

        let header = CacheHeader {
            username: "alice@example.com".into(),
            iterations: 1000,
            vault_version: 7,
            last_sync_epoch: 1_733_900_000,
            trusted_id: Some("abcd1234".into()),
        };
        let payload = CachedVaultPayload {
            raw_blob: b"LPAV\x00\x00\x00\x017".to_vec(),
            private_key_enc: Some("deadbeef".into()),
        };

        cache.write(&dk, header.clone(), &payload).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(cache.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert_eq!(cache.read_header().unwrap(), Some(header));

        let (read_hdr, read_payload) = cache.read(&dk).unwrap();
        assert_eq!(read_hdr.vault_version, 7);
        assert_eq!(read_payload.raw_blob, payload.raw_blob);

        // Wrong key must fail authentication
        let wrong_dk = DecryptionKey::derive("alice@example.com", "wrong-pw", 1000).unwrap();
        assert!(cache.read(&wrong_dk).is_err());

        // Tampering with plaintext header JSON must break AAD authentication
        let mut raw_file = fs::read(cache.path()).unwrap();
        if let Some(pos) = raw_file.windows(4).position(|w| w == b"1000") {
            raw_file[pos] = b'2';
        }
        fs::write(cache.path(), &raw_file).unwrap();
        assert!(cache.read(&dk).is_err());
    }
}
