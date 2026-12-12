use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use gtk4::prelude::*;
use gtk4::{self as gtk, gdk, gio, glib};
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::{KeyringStore, LoginOutcome, VaultCache};

use crate::app_state::{runtime, ActiveSession, AppState, BgEvent};
use crate::clipboard::ClipboardManager;
use crate::session_monitor::{spawn_session_monitors, SessionLockEvent};
use crate::ui::item_editor::show_item_editor;
use crate::ui::login_view::LoginView;
use crate::ui::preferences::show_preferences;
use crate::ui::vault_view::VaultView;

/// Construct and wire the main `AdwApplicationWindow`.
pub fn build_window(app: &adw::Application, demo_mode: bool) -> adw::ApplicationWindow {
    let state = AppState::new();

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("LPVault")
        .default_width(1140)
        .default_height(740)
        .width_request(360)
        .height_request(500)
        .build();

    let toast_overlay = adw::ToastOverlay::new();
    let main_stack = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::Crossfade)
        .build();
    toast_overlay.set_child(Some(&main_stack));
    window.set_content(Some(&toast_overlay));

    let clipboard = ClipboardManager::new(toast_overlay.clone());
    let (bg_tx, bg_rx) = async_channel::unbounded::<BgEvent>();

    let login_view = LoginView::new(state.clone(), bg_tx.clone());
    main_stack.add_named(&login_view.root, Some("login"));

    let vault_view_holder: Rc<RefCell<Option<VaultView>>> = Rc::new(RefCell::new(None));

    // Shared Lock Vault handler (zeroizes secrets + clears clipboard + resets login screen)
    let do_lock: Rc<dyn Fn()> = {
        let st = state.clone();
        let stack = main_stack.clone();
        let login = login_view.clone();
        let clip = clipboard.clone();
        let vvh = vault_view_holder.clone();
        Rc::new(move || {
            if st.borrow().active.is_none() {
                return;
            }
            if let Some(vv) = vvh.borrow().as_ref() {
                vv.item_detail.clear();
            }
            st.borrow_mut().lock();
            clip.clear_now();
            login.reset_to_credentials();
            stack.set_visible_child_name("login");
            clip.show_toast("Vault locked and memory cleared", 2);
        })
    };

    let do_prefs: Rc<dyn Fn()> = {
        let win = window.clone();
        let st = state.clone();
        let clip = clipboard.clone();
        Rc::new(move || {
            show_preferences(&win, st.clone(), clip.clone());
        })
    };

    let do_sign_out: Rc<dyn Fn()> = {
        let st = state.clone();
        let lock_cb = do_lock.clone();
        let clip = clipboard.clone();
        Rc::new(move || {
            let (client_opt, session_opt, email_opt) = {
                let s = st.borrow();
                if let Some(active) = &s.active {
                    (
                        active.client.clone(),
                        active.session.clone(),
                        Some(active.email.clone()),
                    )
                } else {
                    (None, None, s.config.last_email.clone())
                }
            };
            if let Ok(cache) = VaultCache::open_default() {
                let _ = cache.clear();
            }
            runtime().spawn(async move {
                if let (Some(client), Some(session)) = (client_opt, session_opt) {
                    let _ = client.logout(&session).await;
                }
                if let Some(email) = email_opt {
                    let _ = KeyringStore::clear_decryption_key(&email).await;
                }
            });
            lock_cb();
            clip.show_toast("Signed out and cleared local cache", 3);
        })
    };

    let vault_view = VaultView::new(
        state.clone(),
        clipboard.clone(),
        bg_tx.clone(),
        do_lock.clone(),
        do_prefs.clone(),
        do_sign_out.clone(),
    );
    *vault_view_holder.borrow_mut() = Some(vault_view.clone());
    main_stack.add_named(&vault_view.root, Some("vault"));
    main_stack.set_visible_child_name("login");

    // Register GActions for primary menu
    {
        let act = gio::SimpleAction::new("preferences", None);
        let cb = do_prefs.clone();
        act.connect_activate(move |_, _| cb());
        window.add_action(&act);
    }
    {
        let act = gio::SimpleAction::new("generator", None);
        let vv = vault_view.clone();
        act.connect_activate(move |_, _| vv.open_password_generator());
        window.add_action(&act);
    }
    {
        let act = gio::SimpleAction::new("lock", None);
        let cb = do_lock.clone();
        act.connect_activate(move |_, _| cb());
        window.add_action(&act);
    }
    {
        let act = gio::SimpleAction::new("signout", None);
        let cb = do_sign_out.clone();
        act.connect_activate(move |_, _| cb());
        window.add_action(&act);
    }

    // Keyboard shortcuts (Ctrl+F, Ctrl+L, Ctrl+R, Ctrl+N, Ctrl+,, Ctrl+C, Ctrl+Shift+C)
    {
        let key_ctrl = gtk::EventControllerKey::new();
        let st = state.clone();
        let vv = vault_view.clone();
        let clip = clipboard.clone();
        let lock_cb = do_lock.clone();
        let prefs_cb = do_prefs.clone();
        let tx = bg_tx.clone();
        let win_weak = window.downgrade();

        key_ctrl.connect_key_pressed(move |_, key, _, mods| {
            st.borrow_mut().touch_activity();
            let ctrl = mods.contains(gdk::ModifierType::CONTROL_MASK);
            let shift = mods.contains(gdk::ModifierType::SHIFT_MASK);
            if !ctrl || st.borrow().active.is_none() {
                return glib::Propagation::Proceed;
            }

            match key {
                gdk::Key::f | gdk::Key::F => {
                    vv.item_list.search_entry.grab_focus();
                    glib::Propagation::Stop
                }
                gdk::Key::l | gdk::Key::L => {
                    lock_cb();
                    glib::Propagation::Stop
                }
                gdk::Key::r | gdk::Key::R => {
                    vv.trigger_sync();
                    glib::Propagation::Stop
                }
                gdk::Key::comma => {
                    prefs_cb();
                    glib::Propagation::Stop
                }
                gdk::Key::n | gdk::Key::N => {
                    let st_save = st.clone();
                    let tx_save = tx.clone();
                    let clear_secs = st.borrow().config.clipboard_clear_seconds;
                    let on_save: Rc<dyn Fn(lp_core::Account, bool)> = Rc::new(move |mut acc, is_new| {
                        let (is_demo, offline_only, client_opt, session_opt, enc_key) = {
                            let s = st_save.borrow();
                            let Some(active) = &s.active else { return; };
                            (
                                active.is_demo,
                                active.offline_only,
                                active.client.clone(),
                                active.session.clone(),
                                *active.decryption_key.as_bytes(),
                            )
                        };
                        if is_demo || offline_only {
                            if is_new && (acc.id.is_empty() || acc.id == "0") {
                                acc.id = format!(
                                    "local-{}",
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis())
                                        .unwrap_or(1)
                                );
                            }
                            let tx = tx_save.clone();
                            runtime().spawn(async move {
                                let _ = tx.send(BgEvent::AccountSaved { account: Box::new(acc), is_new }).await;
                            });
                        } else if let (Some(client), Some(session)) = (client_opt, session_opt) {
                            let tx = tx_save.clone();
                            runtime().spawn(async move {
                                match client.upsert_account(&session, &enc_key, &acc).await {
                                    Ok(id) => {
                                        acc.id = id;
                                        let _ = tx.send(BgEvent::AccountSaved { account: Box::new(acc), is_new }).await;
                                    }
                                    Err(e) => {
                                        let _ = tx.send(BgEvent::Error(format!("Save failed: {e}"))).await;
                                    }
                                }
                            });
                        }
                    });
                    show_item_editor(&vv.root, None, clip.clone(), clear_secs, on_save);
                    glib::Propagation::Stop
                }
                gdk::Key::c | gdk::Key::C => {
                    // Only intercept Ctrl+C when a text entry does not hold focus
                    let focus_is_editable = win_weak
                        .upgrade()
                        .and_then(|w| gtk::prelude::GtkWindowExt::focus(&w))
                        .is_some_and(|w| w.is::<gtk::Editable>() || w.is::<gtk::TextView>());
                    if focus_is_editable && !shift {
                        return glib::Propagation::Proceed;
                    }
                    let (acc_opt, clear_secs) = {
                        let s = st.borrow();
                        (s.selected_account().cloned(), s.config.clipboard_clear_seconds)
                    };
                    if let Some(acc) = acc_opt {
                        if shift {
                            if !acc.username.is_empty() {
                                clip.copy_plain("Username", &acc.username);
                                return glib::Propagation::Stop;
                            }
                        } else if !acc.password.is_empty() {
                            clip.copy_secret("Password", acc.password.expose(), clear_secs);
                            return glib::Propagation::Stop;
                        }
                    }
                    glib::Propagation::Proceed
                }
                _ => glib::Propagation::Proceed,
            }
        });
        window.add_controller(key_ctrl);
    }

    // Track pointer activity for inactivity auto-lock
    {
        let motion = gtk::EventControllerMotion::new();
        let st = state.clone();
        motion.connect_motion(move |_, _, _| {
            st.borrow_mut().touch_activity();
        });
        window.add_controller(motion);
    }

    // Periodic inactivity auto-lock check (every 15 seconds)
    {
        let st = state.clone();
        let lock_cb = do_lock.clone();
        glib::timeout_add_local(Duration::from_secs(15), move || {
            let should_lock = {
                let s = st.borrow();
                s.active.is_some()
                    && s.config.auto_lock_minutes > 0
                    && s.last_activity.elapsed()
                        >= Duration::from_secs(u64::from(s.config.auto_lock_minutes) * 60)
            };
            if should_lock {
                lock_cb();
            }
            glib::ControlFlow::Continue
        });
    }

    // Spawn D-Bus session monitors (screen lock & suspend)
    {
        let (sess_tx, sess_rx) = async_channel::unbounded::<SessionLockEvent>();
        spawn_session_monitors(runtime(), sess_tx);
        let st = state.clone();
        let lock_cb = do_lock.clone();
        glib::MainContext::default().spawn_local(async move {
            while let Ok(ev) = sess_rx.recv().await {
                let should_lock = {
                    let s = st.borrow();
                    match ev {
                        SessionLockEvent::ScreenLocked => s.config.lock_on_screen_lock,
                        SessionLockEvent::SystemSuspending => s.config.lock_on_suspend,
                    }
                };
                if should_lock {
                    lock_cb();
                }
            }
        });
    }

    // Main background event loop on the GLib MainContext
    {
        let st = state.clone();
        let stack = main_stack.clone();
        let login = login_view.clone();
        let vv = vault_view.clone();
        let clip = clipboard.clone();
        let tx = bg_tx.clone();

        glib::MainContext::default().spawn_local(async move {
            while let Ok(event) = bg_rx.recv().await {
                match event {
                    BgEvent::LoginResult(Ok(LoginOutcome::Authenticated { session, decryption_key }), trust) => {
                        let session = *session;
                        let client = st.borrow().pending_client.clone();
                        let trusted_id = st.borrow().config.trusted_device_id.clone();
                        let enable_keyring = st.borrow().config.enable_keyring_quick_unlock;
                        let email = session.username.clone();
                        login.set_busy(true, "Syncing and decrypting vault...");

                        let tx_inner = tx.clone();
                        runtime().spawn(async move {
                            let Some(client) = client else {
                                let _ = tx_inner.send(BgEvent::Error("Missing HTTP client".into())).await;
                                return;
                            };
                            if trust {
                                if let Some(uuid) = trusted_id.as_deref() {
                                    let _ = client.trust_device(&session, uuid, None).await;
                                }
                            }
                            if enable_keyring {
                                let _ = KeyringStore::store_decryption_key(&email, &decryption_key).await;
                            }
                            match client.sync_vault(&session, &decryption_key).await {
                                Ok((vault, raw_blob)) => {
                                    AppState::persist_cache(&session, &decryption_key, raw_blob, trusted_id);
                                    let _ = tx_inner
                                        .send(BgEvent::VaultLoaded(Box::new(ActiveSession {
                                            email,
                                            is_demo: false,
                                            offline_only: false,
                                            client: Some(client),
                                            session: Some(session),
                                            decryption_key,
                                            vault,
                                        })))
                                        .await;
                                }
                                Err(e) => {
                                    let _ = tx_inner
                                        .send(BgEvent::Error(format!("Failed to sync vault: {e}")))
                                        .await;
                                }
                            }
                        });
                    }
                    BgEvent::LoginResult(Ok(LoginOutcome::MfaOtpRequired(challenge)), _) => {
                        st.borrow_mut().pending_otp = Some(challenge.clone());
                        login.show_otp_challenge(&challenge);
                    }
                    BgEvent::LoginResult(Ok(LoginOutcome::MfaOutOfBandPending(challenge)), trust) => {
                        let is_retry = st.borrow().pending_oob.is_some();
                        st.borrow_mut().pending_oob = Some(challenge.clone());
                        login.show_oob_challenge(&challenge);

                        if let Some(client) = st.borrow().pending_client.clone() {
                            let tx_poll = tx.clone();
                            let st_check = st.clone();
                            // Delay slightly on retry to avoid hammering login.php
                            glib::timeout_add_local_once(
                                Duration::from_millis(if is_retry { 1500 } else { 100 }),
                                move || {
                                    if st_check.borrow().pending_oob.is_none() {
                                        return;
                                    }
                                    runtime().spawn(async move {
                                        let res = client
                                            .poll_oob(&challenge, is_retry, trust)
                                            .await
                                            .map_err(|e| e.to_string());
                                        let _ = tx_poll.send(BgEvent::LoginResult(res, trust)).await;
                                    });
                                },
                            );
                        }
                    }
                    BgEvent::LoginResult(Err(err_msg), _) => {
                        st.borrow_mut().pending_oob = None;
                        login.show_error(&err_msg);
                    }
                    BgEvent::VaultLoaded(active_box) => {
                        let active = *active_box;
                        let first_id = active.vault.accounts.first().map(|a| a.id.clone());
                        let count = active.vault.accounts.len();
                        {
                            let mut s = st.borrow_mut();
                            s.pending_otp = None;
                            s.pending_oob = None;
                            s.active = Some(active);
                            s.selected_account_id = first_id;
                            s.touch_activity();
                        }
                        login.reset_to_credentials();
                        vv.refresh_all();
                        stack.set_visible_child_name("vault");
                        clip.show_toast(&format!("Vault unlocked ({count} items)"), 2);
                    }
                    BgEvent::VaultSynced { vault } => {
                        let count = vault.accounts.len();
                        if let Some(active) = &mut st.borrow_mut().active {
                            active.vault = vault;
                        }
                        vv.refresh_all();
                        clip.show_toast(&format!("Vault synced ({count} items)"), 2);
                    }
                    BgEvent::AccountSaved { account, is_new } => {
                        let account = *account;
                        let saved_id = account.id.clone();
                        {
                            let mut s = st.borrow_mut();
                            if let Some(active) = &mut s.active {
                                if is_new {
                                    active.vault.accounts.push(account);
                                } else if let Some(existing) = active
                                    .vault
                                    .accounts
                                    .iter_mut()
                                    .find(|a| a.id == saved_id)
                                {
                                    *existing = account;
                                } else {
                                    active.vault.accounts.push(account);
                                }
                            }
                            s.selected_account_id = Some(saved_id);
                        }
                        vv.refresh_all();
                        clip.show_toast(if is_new { "Item created" } else { "Item saved" }, 2);
                    }
                    BgEvent::AccountDeleted { account_id } => {
                        {
                            let mut s = st.borrow_mut();
                            if let Some(active) = &mut s.active {
                                active.vault.accounts.retain(|a| a.id != account_id);
                            }
                            if s.selected_account_id.as_deref() == Some(account_id.as_str()) {
                                s.selected_account_id = None;
                            }
                        }
                        vv.refresh_all();
                        clip.show_toast("Item deleted", 2);
                    }
                    BgEvent::Error(msg) => {
                        if st.borrow().active.is_some() {
                            vv.refresh_all();
                            clip.show_toast(&msg, 4);
                        } else {
                            login.show_error(&msg);
                        }
                    }
                }
            }
        });
    }

    // If launched with `--demo`, immediately decrypt and open the synthetic demo vault.
    if demo_mode {
        login_view.set_busy(true, "Decrypting encrypted demo vault...");
        let tx = bg_tx.clone();
        runtime().spawn(async move {
            let ev = tokio::task::spawn_blocking(AppState::build_demo_session)
                .await
                .unwrap_or_else(|e| BgEvent::Error(format!("Demo init error: {e}")));
            let _ = tx.send(ev).await;
        });
    }

    window
}
