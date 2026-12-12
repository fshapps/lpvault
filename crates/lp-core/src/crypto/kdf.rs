use std::fmt;

use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{LpError, Result};

/// Length of LastPass AES-256 symmetric keys in bytes.
pub const KEY_LEN: usize = 32;

/// Master vault decryption key derived locally from `(username, master_password, iterations)`.
///
/// This key MUST never be transmitted to LastPass servers or logged.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptionKey {
    bytes: [u8; KEY_LEN],
}

impl DecryptionKey {
    /// Derive a [`DecryptionKey`] using LastPass's key derivation rules:
    /// - `iterations <= 1`: `SHA-256(lowercase(username) || password)` (legacy)
    /// - `iterations > 1`: `PBKDF2-HMAC-SHA256(password, lowercase(username), iterations)`
    pub fn derive(username: &str, password: &str, iterations: u32) -> Result<Self> {
        let user_lower = username.trim().to_lowercase();
        if user_lower.is_empty() {
            return Err(LpError::Kdf("username must not be empty".into()));
        }

        let mut bytes = [0u8; KEY_LEN];
        if iterations <= 1 {
            let mut hasher = Sha256::new();
            hasher.update(user_lower.as_bytes());
            hasher.update(password.as_bytes());
            bytes.copy_from_slice(&hasher.finalize());
        } else {
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                user_lower.as_bytes(),
                iterations,
                &mut bytes,
            );
        }

        let key = Self { bytes };
        key.try_mlock();
        Ok(key)
    }

    /// Construct from raw 32-byte key material (used for keyring restore or tests).
    pub fn from_raw(bytes: [u8; KEY_LEN]) -> Self {
        let key = Self { bytes };
        key.try_mlock();
        key
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Best-effort `mlock` on Linux to discourage swapping key bytes to disk.
    /// Gracefully ignored when `RLIMIT_MEMLOCK` does not permit locking.
    #[cfg(target_os = "linux")]
    fn try_mlock(&self) {
        unsafe {
            let _ = libc::mlock(
                self.bytes.as_ptr() as *const libc::c_void,
                std::mem::size_of::<[u8; KEY_LEN]>(),
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn try_mlock(&self) {}
}

impl fmt::Debug for DecryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecryptionKey([REDACTED])")
    }
}

/// Hex-encoded login authentication hash sent to `login.php`.
///
/// Derived by hashing the [`DecryptionKey`] with the master password so the server
/// can authenticate the user without ever learning the decryption key.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginKey(Zeroizing<String>);

impl LoginKey {
    /// Derive both the local [`DecryptionKey`] and the server [`LoginKey`].
    pub fn derive_pair(
        username: &str,
        password: &str,
        iterations: u32,
    ) -> Result<(DecryptionKey, Self)> {
        let decryption_key = DecryptionKey::derive(username, password, iterations)?;
        let login_key = Self::from_decryption_key(&decryption_key, password, iterations);
        Ok((decryption_key, login_key))
    }

    /// Derive a [`LoginKey`] directly from an already-computed [`DecryptionKey`].
    pub fn from_decryption_key(
        decryption_key: &DecryptionKey,
        password: &str,
        iterations: u32,
    ) -> Self {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        if iterations <= 1 {
            let first_hex = Zeroizing::new(hex::encode(decryption_key.as_bytes()));
            let mut hasher = Sha256::new();
            hasher.update(first_hex.as_bytes());
            hasher.update(password.as_bytes());
            out.copy_from_slice(&hasher.finalize());
        } else {
            pbkdf2_hmac::<Sha256>(
                decryption_key.as_bytes(),
                password.as_bytes(),
                1,
                out.as_mut(),
            );
        }
        Self(Zeroizing::new(hex::encode(out.as_ref())))
    }

    pub fn as_hex(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for LoginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verified independently against Python `hashlib.sha256` matching `lastpass-cli/kdf.c`.
    #[test]
    fn golden_vector_legacy_sha256() {
        let username = "my-test-account@example.com";
        let password = "My Super Secret Password!";
        let (_dk, lk) = LoginKey::derive_pair(username, password, 1).unwrap();
        assert_eq!(
            lk.as_hex(),
            "d98e81f3ac50a83e792bcd9f9295cff3bc56d661d331e2f6bfe1711f835b8ff1"
        );
    }

    /// Verified independently against Python `hashlib.pbkdf2_hmac` matching `lastpass-cli/kdf.c`.
    #[test]
    fn golden_vector_pbkdf2_100_iterations() {
        let username = "my-test-account@example.com";
        let password = "My Super Secret Password!";
        let (_dk, lk) = LoginKey::derive_pair(username, password, 100).unwrap();
        assert_eq!(
            lk.as_hex(),
            "e1fa5e3c0a0008cac98cc0fb69e31cd2dfac6e026ef00da55df4263e1836e35a"
        );
    }

    #[test]
    fn username_case_and_whitespace_normalized() {
        let (dk1, lk1) = LoginKey::derive_pair("User@Example.COM ", "pass123", 1000).unwrap();
        let (dk2, lk2) = LoginKey::derive_pair("user@example.com", "pass123", 1000).unwrap();
        assert_eq!(dk1.as_bytes(), dk2.as_bytes());
        assert_eq!(lk1.as_hex(), lk2.as_hex());
    }

    #[test]
    fn debug_redacts_keys() {
        let (dk, lk) = LoginKey::derive_pair("u@example.com", "secret", 10).unwrap();
        assert_eq!(format!("{dk:?}"), "DecryptionKey([REDACTED])");
        assert_eq!(format!("{lk:?}"), "LoginKey([REDACTED])");
    }
}
