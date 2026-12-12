use zeroize::Zeroize;

use crate::crypto::kdf::KEY_LEN;
use crate::secret::SecretString;

/// High-level item classification derived from LastPass URL (`http://sn`), `sn` flag, and `NoteType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    Login,
    SecureNote,
    PaymentCard,
    Address,
    BankAccount,
    WifiPassword,
    SshKey,
}

impl ItemKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::SecureNote => "Secure Note",
            Self::PaymentCard => "Payment Card",
            Self::Address => "Address",
            Self::BankAccount => "Bank Account",
            Self::WifiPassword => "Wi-Fi Password",
            Self::SshKey => "SSH Key",
        }
    }

    pub fn icon_name(self) -> &'static str {
        match self {
            Self::Login => "dialog-password-symbolic",
            Self::SecureNote => "document-edit-symbolic",
            Self::PaymentCard => "credit-card-symbolic",
            Self::Address => "mark-location-symbolic",
            Self::BankAccount => "building-symbolic",
            Self::WifiPassword => "network-wireless-symbolic",
            Self::SshKey => "utilities-terminal-symbolic",
        }
    }

    pub fn from_note_type(note_type: &str) -> Self {
        match note_type.trim().to_ascii_lowercase().as_str() {
            "payment card" | "credit card" => Self::PaymentCard,
            "address" => Self::Address,
            "bank account" => Self::BankAccount,
            "wi-fi password" | "wifi password" => Self::WifiPassword,
            "ssh key" => Self::SshKey,
            _ => Self::SecureNote,
        }
    }
}

/// Custom form field (`ACFL` / `ACOF` chunk) attached to an [`Account`].
#[derive(Debug, Clone)]
pub struct CustomField {
    pub name: String,
    pub field_type: String,
    pub value: SecretString,
    pub checked: bool,
}

impl Zeroize for CustomField {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.field_type.zeroize();
        self.value.zeroize();
        self.checked = false;
    }
}

/// Attachment metadata (`ATTA` chunk) linked to an [`Account`].
#[derive(Debug, Clone)]
pub struct Attachment {
    pub id: String,
    pub parent_id: String,
    pub mime_type: String,
    pub storage_key: String,
    pub size: u64,
    pub filename: String,
}

/// Decrypted shared folder (`SHAR` chunk).
#[derive(Clone)]
pub struct SharedFolder {
    pub id: String,
    pub name: String,
    pub key: [u8; KEY_LEN],
    pub readonly: bool,
    pub can_administer: bool,
}

impl std::fmt::Debug for SharedFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedFolder")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("key", &"[REDACTED]")
            .field("readonly", &self.readonly)
            .field("can_administer", &self.can_administer)
            .finish()
    }
}

impl Zeroize for SharedFolder {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.name.zeroize();
        self.key.zeroize();
        self.readonly = false;
        self.can_administer = false;
    }
}

impl Drop for SharedFolder {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// A single decrypted LastPass vault item (`ACCT` chunk).
#[derive(Debug, Clone)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub group: String,
    pub url: String,
    pub username: String,
    pub password: SecretString,
    pub note: SecretString,
    pub totp_secret: Option<SecretString>,
    pub favorite: bool,
    pub pw_protect: bool,
    pub is_secure_note: bool,
    pub note_type: String,
    pub kind: ItemKind,
    pub share_id: Option<String>,
    pub share_name: Option<String>,
    pub last_touch: String,
    pub last_modified_gmt: String,
    pub created_gmt: String,
    pub attach_key: Option<SecretString>,
    pub custom_fields: Vec<CustomField>,
    pub attachments: Vec<Attachment>,
}

impl Account {
    /// Construct a new unsaved account ready for creation via `show_website.php`.
    pub fn new_login(name: impl Into<String>, url: impl Into<String>, username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            id: "0".to_string(),
            name: name.into(),
            group: String::new(),
            url: url.into(),
            username: username.into(),
            password: SecretString::new(password),
            note: SecretString::default(),
            totp_secret: None,
            favorite: false,
            pw_protect: false,
            is_secure_note: false,
            note_type: String::new(),
            kind: ItemKind::Login,
            share_id: None,
            share_name: None,
            last_touch: String::new(),
            last_modified_gmt: String::new(),
            created_gmt: String::new(),
            attach_key: None,
            custom_fields: Vec::new(),
            attachments: Vec::new(),
        }
    }

    /// Folder display path including shared folder prefix if present.
    pub fn display_folder(&self) -> String {
        match (&self.share_name, self.group.is_empty()) {
            (Some(share), true) => share.clone(),
            (Some(share), false) => format!("{share}/{}", self.group),
            (None, true) => String::new(),
            (None, false) => self.group.clone(),
        }
    }

    /// Clean host/domain string for display and icon monogram generation.
    pub fn display_domain(&self) -> Option<String> {
        if self.url.is_empty() || self.url == "http://sn" || self.url == "http://group" {
            return None;
        }
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.trim_start_matches("www.").to_string()))
            .filter(|h| !h.is_empty())
    }

    /// Matches a case-insensitive search query against non-secret searchable metadata.
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        self.name.to_ascii_lowercase().contains(&q)
            || self.username.to_ascii_lowercase().contains(&q)
            || self.url.to_ascii_lowercase().contains(&q)
            || self.group.to_ascii_lowercase().contains(&q)
            || self
                .share_name
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
    }
}

impl Zeroize for Account {
    fn zeroize(&mut self) {
        self.password.zeroize();
        self.note.zeroize();
        if let Some(t) = &mut self.totp_secret {
            t.zeroize();
        }
        if let Some(a) = &mut self.attach_key {
            a.zeroize();
        }
        for f in &mut self.custom_fields {
            f.zeroize();
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Complete decrypted LastPass vault snapshot.
#[derive(Debug, Default)]
pub struct Vault {
    pub version: u64,
    pub local_version: bool,
    pub accounts: Vec<Account>,
    pub shares: Vec<SharedFolder>,
}

impl Vault {
    /// Distinct non-empty personal folder names sorted alphabetically.
    pub fn personal_folders(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for acc in &self.accounts {
            if acc.share_id.is_none() && !acc.group.is_empty() {
                set.insert(acc.group.clone());
            }
        }
        set.into_iter().collect()
    }

    /// Look up a shared folder by ID.
    pub fn share_by_id(&self, share_id: &str) -> Option<&SharedFolder> {
        self.shares.iter().find(|s| s.id == share_id)
    }

    /// Look up the encryption key for a given `share_id`.
    pub fn share_key(&self, share_id: &str) -> Option<&[u8; KEY_LEN]> {
        self.share_by_id(share_id).map(|s| &s.key)
    }

    /// Returns `true` if the account belongs to a read-only shared folder.
    pub fn is_account_readonly(&self, account: &Account) -> bool {
        account
            .share_id
            .as_deref()
            .and_then(|sid| self.share_by_id(sid))
            .is_some_and(|s| s.readonly)
    }

    /// All shared folders that the user has write access to.
    pub fn writable_shares(&self) -> Vec<&SharedFolder> {
        self.shares.iter().filter(|s| !s.readonly).collect()
    }
}

impl Zeroize for Vault {
    fn zeroize(&mut self) {
        for acc in &mut self.accounts {
            acc.zeroize();
        }
        self.accounts.clear();
        for share in &mut self.shares {
            share.zeroize();
        }
        self.shares.clear();
    }
}
