use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Instant;

use lp_core::blob::{build_demo_vault_blob, parse_vault_blob, DEMO_EMAIL, DEMO_ITERATIONS, DEMO_PASSWORD};
use lp_core::{
    Account, AppConfig, CacheHeader, CachedVaultPayload, DecryptionKey, LastPassClient,
    LoginOutcome, MfaChallenge, OobChallenge, PrivateKey, Session, Vault, VaultCache,
};
use zeroize::Zeroize;

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub fn runtime() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("lpvault-worker")
            .build()
            .expect("failed to initialize Tokio runtime")
    })
}

/// Active sidebar navigation filter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SidebarFilter {
    #[default]
    All,
    Favorites,
    Logins,
    SecureNotes,
    PaymentCards,
    TotpOnly,
    Folder(String),
    SharedFolder(String),
}

/// Sort order for the middle item list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    NameAsc,
    NameDesc,
    RecentlyModified,
}

/// Decrypted in-memory vault session; cleared & zeroized on lock.
pub struct ActiveSession {
    pub email: String,
    pub is_demo: bool,
    pub offline_only: bool,
    pub client: Option<LastPassClient>,
    pub session: Option<Session>,
    pub decryption_key: DecryptionKey,
    pub vault: Vault,
}

impl ActiveSession {
    pub fn lock_and_zeroize(&mut self) {
        self.vault.zeroize();
        self.decryption_key.zeroize();
        self.session = None;
    }
}

/// Events produced by background async tasks and consumed on the GTK main loop.
pub enum BgEvent {
    LoginResult(Result<LoginOutcome, String>, bool /* trust_device */),
    VaultLoaded(Box<ActiveSession>),
    VaultSynced {
        vault: Vault,
    },
    AccountSaved {
        account: Box<Account>,
        is_new: bool,
    },
    AccountDeleted {
        account_id: String,
    },
    Error(String),
}

/// Shared UI state held inside `Rc<RefCell<AppState>>` on the GTK main thread.
pub struct AppState {
    pub config: AppConfig,
    pub active: Option<ActiveSession>,
    pub pending_otp: Option<MfaChallenge>,
    pub pending_oob: Option<OobChallenge>,
    pub pending_trust: bool,
    pub pending_client: Option<LastPassClient>,
    pub sidebar_filter: SidebarFilter,
    pub search_query: String,
    pub sort_order: SortOrder,
    pub selected_account_id: Option<String>,
    pub last_activity: Instant,
}

impl AppState {
    pub fn new() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            config: AppConfig::load_default(),
            active: None,
            pending_otp: None,
            pending_oob: None,
            pending_trust: false,
            pending_client: None,
            sidebar_filter: SidebarFilter::All,
            search_query: String::new(),
            sort_order: SortOrder::NameAsc,
            selected_account_id: None,
            last_activity: Instant::now(),
        }))
    }

    pub fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn lock(&mut self) {
        if let Some(mut active) = self.active.take() {
            active.lock_and_zeroize();
        }
        self.selected_account_id = None;
        self.pending_otp = None;
        self.pending_oob = None;
    }

    pub fn selected_account(&self) -> Option<&Account> {
        let id = self.selected_account_id.as_deref()?;
        let active = self.active.as_ref()?;
        active.vault.accounts.iter().find(|a| a.id == id)
    }

    /// Build a live encrypted demo session synchronously on a worker thread.
    pub fn build_demo_session() -> BgEvent {
        let dk = DecryptionKey::derive(DEMO_EMAIL, DEMO_PASSWORD, DEMO_ITERATIONS)
            .expect("demo KDF valid");
        let (blob, pk) = build_demo_vault_blob(&dk);
        let vault = parse_vault_blob(&blob, &dk, Some(&pk)).expect("demo blob parses");
        BgEvent::VaultLoaded(Box::new(ActiveSession {
            email: DEMO_EMAIL.to_string(),
            is_demo: true,
            offline_only: true,
            client: None,
            session: None,
            decryption_key: dk,
            vault,
        }))
    }

    /// Unlock from the local AES-256-GCM encrypted offline cache.
    pub fn unlock_offline_cache(password: String) -> BgEvent {
        let cache = match VaultCache::open_default() {
            Ok(c) => c,
            Err(e) => return BgEvent::Error(format!("Failed to open cache: {e}")),
        };
        let header = match cache.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => return BgEvent::Error("No offline vault cache found on this machine.".into()),
            Err(e) => return BgEvent::Error(format!("Corrupt offline cache header: {e}")),
        };
        let dk = match DecryptionKey::derive(&header.username, &password, header.iterations) {
            Ok(k) => k,
            Err(e) => return BgEvent::Error(format!("Key derivation failed: {e}")),
        };
        let (_hdr, payload) = match cache.read(&dk) {
            Ok(res) => res,
            Err(_) => {
                return BgEvent::Error(
                    "Incorrect master password or corrupted offline vault cache.".into(),
                )
            }
        };
        let private_key = payload
            .private_key_enc
            .as_deref()
            .and_then(|enc| PrivateKey::from_lastpass_enc(enc, &dk).ok());
        let vault = match parse_vault_blob(&payload.raw_blob, &dk, private_key.as_ref()) {
            Ok(v) => v,
            Err(e) => return BgEvent::Error(format!("Failed to decrypt cached vault: {e}")),
        };
        BgEvent::VaultLoaded(Box::new(ActiveSession {
            email: header.username,
            is_demo: false,
            offline_only: true,
            client: None,
            session: None,
            decryption_key: dk,
            vault,
        }))
    }

    /// Persist a freshly synced encrypted blob to the local AES-256-GCM offline cache.
    pub fn persist_cache(
        session: &Session,
        decryption_key: &DecryptionKey,
        raw_blob: Vec<u8>,
        trusted_id: Option<String>,
    ) {
        if let Ok(cache) = VaultCache::open_default() {
            let header = CacheHeader {
                username: session.username.clone(),
                iterations: session.iterations,
                vault_version: session.accts_version,
                last_sync_epoch: 0,
                trusted_id,
            };
            let payload = CachedVaultPayload {
                raw_blob,
                private_key_enc: session.private_key_enc.clone(),
            };
            if let Err(e) = cache.write(decryption_key, header, &payload) {
                tracing::warn!("failed to write offline cache: {e}");
            }
        }
    }
}
