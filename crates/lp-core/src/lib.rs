//! `lp-core`: Pure-Rust LastPass cryptography, binary vault parser, HTTPS API client,
//! encrypted offline cache, and Linux Secret Service / Portal keyring integration.

pub mod blob;
pub mod crypto;
pub mod error;
pub mod protocol;
pub mod secret;
pub mod storage;

pub use blob::{Account, Attachment, CustomField, ItemKind, SharedFolder, Vault};
pub use crypto::{
    estimate_entropy_bits, generate_passphrase, generate_password, DecryptionKey, LoginKey,
    PassphraseOptions, PasswordOptions, PasswordStrength, PrivateKey, TotpCode, TotpConfig,
};
pub use error::{LpError, Result};
pub use protocol::{LastPassClient, LoginOutcome, MfaChallenge, MfaKind, OobChallenge, Session};
pub use secret::{SecretBytes, SecretString};
pub use storage::{AppConfig, CacheHeader, CachedVaultPayload, KeyringStore, VaultCache};
