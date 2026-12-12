use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::error::{LpError, Result};

/// User preferences persisted in `$XDG_CONFIG_HOME/lpvault/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub auto_lock_minutes: u32,
    pub lock_on_screen_lock: bool,
    pub lock_on_suspend: bool,
    pub clipboard_clear_seconds: u32,
    pub enable_keyring_quick_unlock: bool,
    pub last_email: Option<String>,
    pub trusted_device_id: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            lock_on_screen_lock: true,
            lock_on_suspend: true,
            clipboard_clear_seconds: 30,
            enable_keyring_quick_unlock: false,
            last_email: None,
            trusted_device_id: None,
        }
    }
}

impl AppConfig {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = ProjectDirs::from("io.github", "lpvault", "LPVault")
            .ok_or_else(|| LpError::Storage("could not resolve XDG config directory".into()))?;
        Ok(dirs.config_dir().join("config.toml"))
    }

    pub fn load_default() -> Self {
        Self::default_path()
            .ok()
            .and_then(|p| Self::load_from(&p).ok())
            .unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw)
            .map_err(|e| LpError::Storage(format!("failed to parse config.toml: {e}")))
    }

    pub fn save_default(&self) -> Result<()> {
        let path = Self::default_path()?;
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = toml::to_string_pretty(self)
            .map_err(|e| LpError::Storage(format!("failed to serialize config: {e}")))?;
        fs::write(path, raw)?;
        Ok(())
    }
}
