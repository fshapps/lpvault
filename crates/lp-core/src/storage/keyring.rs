use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::crypto::kdf::{DecryptionKey, KEY_LEN};
use crate::error::{LpError, Result};

const APP_ID: &str = "io.github.lpvault.App";
const ITEM_LABEL: &str = "LPVault Quick-Unlock Key";

/// Pure-Rust Linux Keyring integration via `oo7`.
///
/// Automatically selects the Flatpak Secret Portal (`org.freedesktop.portal.Secret`)
/// when running inside a sandbox, or Freedesktop Secret Service (`org.freedesktop.secrets`,
/// e.g. GNOME Keyring / KWallet) on native host installations.
pub struct KeyringStore;

impl KeyringStore {
    fn attrs(email: &str) -> HashMap<&'static str, String> {
        let mut m = HashMap::new();
        m.insert("app", APP_ID.to_string());
        m.insert("kind", "decryption_key".to_string());
        m.insert("email", email.trim().to_lowercase());
        m
    }

    /// Store the derived [`DecryptionKey`] inside the user's Linux Keyring for opt-in quick unlock.
    pub async fn store_decryption_key(email: &str, key: &DecryptionKey) -> Result<()> {
        let keyring = oo7::Keyring::new()
            .await
            .map_err(|e| LpError::Keyring(format!("failed to open OS keyring: {e}")))?;
        let attrs = Self::attrs(email);
        keyring
            .create_item(ITEM_LABEL, &attrs, key.as_bytes().as_slice(), true)
            .await
            .map_err(|e| LpError::Keyring(format!("failed to store key in keyring: {e}")))?;
        Ok(())
    }

    /// Retrieve a previously saved [`DecryptionKey`] from the user's Linux Keyring.
    pub async fn load_decryption_key(email: &str) -> Result<Option<DecryptionKey>> {
        let keyring = oo7::Keyring::new()
            .await
            .map_err(|e| LpError::Keyring(format!("failed to open OS keyring: {e}")))?;
        let attrs = Self::attrs(email);
        let items = keyring
            .search_items(&attrs)
            .await
            .map_err(|e| LpError::Keyring(format!("keyring search failed: {e}")))?;

        let Some(item) = items.into_iter().next() else {
            return Ok(None);
        };
        let secret = Zeroizing::new(
            item.secret()
                .await
                .map_err(|e| LpError::Keyring(format!("failed to read keyring secret: {e}")))?
                .to_vec(),
        );
        let raw: [u8; KEY_LEN] = secret
            .as_slice()
            .try_into()
            .map_err(|_| LpError::Keyring("keyring stored key has invalid length".into()))?;
        Ok(Some(DecryptionKey::from_raw(raw)))
    }

    /// Remove any saved quick-unlock key for `email` from the Linux Keyring.
    pub async fn clear_decryption_key(email: &str) -> Result<()> {
        let keyring = oo7::Keyring::new()
            .await
            .map_err(|e| LpError::Keyring(format!("failed to open OS keyring: {e}")))?;
        let attrs = Self::attrs(email);
        keyring
            .delete(&attrs)
            .await
            .map_err(|e| LpError::Keyring(format!("failed to delete keyring item: {e}")))?;
        Ok(())
    }
}
