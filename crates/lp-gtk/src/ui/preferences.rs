use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::KeyringStore;

use crate::app_state::{runtime, AppState};
use crate::clipboard::ClipboardManager;

/// Present the `AdwPreferencesDialog` for auto-lock, clipboard auto-clear, and OS Keyring settings.
pub fn show_preferences(
    parent: &impl IsA<gtk::Widget>,
    state: Rc<RefCell<AppState>>,
    clipboard: ClipboardManager,
) {
    let dialog = adw::PreferencesDialog::builder()
        .title("Preferences")
        .build();

    let security_page = adw::PreferencesPage::builder()
        .title("Security")
        .icon_name("security-high-symbolic")
        .build();

    let lock_group = adw::PreferencesGroup::builder()
        .title("Vault Locking")
        .description("Automatically zeroize decrypted secrets from memory when idle or locked.")
        .build();

    let cfg = state.borrow().config.clone();

    let auto_lock_row = adw::SpinRow::with_range(0.0, 240.0, 1.0);
    auto_lock_row.set_title("Auto-Lock Timeout (minutes)");
    auto_lock_row.set_subtitle("Set to 0 to disable inactivity auto-lock");
    auto_lock_row.set_value(f64::from(cfg.auto_lock_minutes));

    let screen_lock_row = adw::SwitchRow::builder()
        .title("Lock When Screen Locks")
        .subtitle("Listen for GNOME / Freedesktop ScreenSaver lock signals")
        .active(cfg.lock_on_screen_lock)
        .build();

    let suspend_lock_row = adw::SwitchRow::builder()
        .title("Lock on System Suspend")
        .subtitle("Listen for systemd-logind PrepareForSleep signals")
        .active(cfg.lock_on_suspend)
        .build();

    lock_group.add(&auto_lock_row);
    lock_group.add(&screen_lock_row);
    lock_group.add(&suspend_lock_row);
    security_page.add(&lock_group);

    let clip_group = adw::PreferencesGroup::builder()
        .title("Clipboard & Keyring")
        .build();

    let clip_clear_row = adw::SpinRow::with_range(0.0, 300.0, 5.0);
    clip_clear_row.set_title("Clear Copied Secrets After (seconds)");
    clip_clear_row.set_subtitle("Set to 0 to keep secrets on clipboard until replaced");
    clip_clear_row.set_value(f64::from(cfg.clipboard_clear_seconds));

    let keyring_row = adw::SwitchRow::builder()
        .title("Linux Keyring Quick Unlock")
        .subtitle("Store wrapped decryption key in GNOME Keyring / KWallet / Flatpak Secret Portal")
        .active(cfg.enable_keyring_quick_unlock)
        .build();

    clip_group.add(&clip_clear_row);
    clip_group.add(&keyring_row);
    security_page.add(&clip_group);

    dialog.add(&security_page);

    // Persist changes immediately
    {
        let st = state.clone();
        auto_lock_row.connect_value_notify(move |row| {
            let mut s = st.borrow_mut();
            s.config.auto_lock_minutes = row.value() as u32;
            let _ = s.config.save_default();
        });
    }
    {
        let st = state.clone();
        screen_lock_row.connect_active_notify(move |row| {
            let mut s = st.borrow_mut();
            s.config.lock_on_screen_lock = row.is_active();
            let _ = s.config.save_default();
        });
    }
    {
        let st = state.clone();
        suspend_lock_row.connect_active_notify(move |row| {
            let mut s = st.borrow_mut();
            s.config.lock_on_suspend = row.is_active();
            let _ = s.config.save_default();
        });
    }
    {
        let st = state.clone();
        clip_clear_row.connect_value_notify(move |row| {
            let mut s = st.borrow_mut();
            s.config.clipboard_clear_seconds = row.value() as u32;
            let _ = s.config.save_default();
        });
    }
    {
        let st = state.clone();
        let clip = clipboard.clone();
        keyring_row.connect_active_notify(move |row| {
            let enabled = row.is_active();
            let (email_opt, key_opt) = {
                let mut s = st.borrow_mut();
                s.config.enable_keyring_quick_unlock = enabled;
                let _ = s.config.save_default();
                if let Some(active) = &s.active {
                    (Some(active.email.clone()), Some(active.decryption_key.clone()))
                } else {
                    (s.config.last_email.clone(), None)
                }
            };

            if let Some(email) = email_opt {
                if enabled {
                    if let Some(dk) = key_opt {
                        runtime().spawn(async move {
                            let _ = KeyringStore::store_decryption_key(&email, &dk).await;
                        });
                        clip.show_toast("Keyring quick unlock enabled", 2);
                    }
                } else {
                    runtime().spawn(async move {
                        let _ = KeyringStore::clear_decryption_key(&email).await;
                    });
                    clip.show_toast("Keyring quick unlock key removed", 2);
                }
            }
        });
    }

    dialog.present(Some(parent));
}
