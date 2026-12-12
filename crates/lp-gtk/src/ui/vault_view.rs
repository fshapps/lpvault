use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, gio, Orientation};
use libadwaita as adw;

use lp_core::Account;

use crate::app_state::{runtime, AppState, BgEvent, SidebarFilter};
use crate::clipboard::ClipboardManager;
use crate::ui::item_detail::ItemDetail;
use crate::ui::item_editor::{show_item_editor, SaveAccountCallback};
use crate::ui::item_list::ItemList;
use crate::ui::password_gen::show_password_generator;
use crate::ui::sidebar::Sidebar;

/// Main unlocked 3-pane adaptive vault view (`AdwNavigationSplitView` + middle list + detail pane).
#[derive(Clone)]
pub struct VaultView {
    pub root: gtk::Box,
    pub sidebar: Sidebar,
    pub item_list: ItemList,
    pub item_detail: ItemDetail,
    banner: gtk::Label,
    sync_btn: gtk::Button,
    state: Rc<RefCell<AppState>>,
    clipboard: ClipboardManager,
    bg_tx: async_channel::Sender<BgEvent>,
    save_account: SaveAccountCallback,
}

impl VaultView {
    pub fn new(
        state: Rc<RefCell<AppState>>,
        clipboard: ClipboardManager,
        bg_tx: async_channel::Sender<BgEvent>,
        on_lock: Rc<dyn Fn()>,
        on_open_prefs: Rc<dyn Fn()>,
        on_sign_out: Rc<dyn Fn()>,
    ) -> Self {
        let root = gtk::Box::new(Orientation::Vertical, 0);

        let banner = gtk::Label::new(None);
        banner.add_css_class("lp-demo-banner");
        banner.set_visible(false);
        root.append(&banner);

        let split_view = adw::NavigationSplitView::builder()
            .vexpand(true)
            .min_sidebar_width(210.0)
            .max_sidebar_width(280.0)
            .build();

        // --- Sidebar Page ---
        let sidebar_toolbar = adw::ToolbarView::new();
        let sidebar_header = adw::HeaderBar::new();
        let sidebar_title = adw::WindowTitle::new("LPVault", "");
        sidebar_header.set_title_widget(Some(&sidebar_title));

        // Primary menu button
        let menu = gio::Menu::new();
        menu.append(Some("Preferences"), Some("win.preferences"));
        menu.append(Some("Password Generator"), Some("win.generator"));
        menu.append(Some("Lock Vault"), Some("win.lock"));
        menu.append(Some("Sign Out & Clear Cache"), Some("win.signout"));

        let menu_btn = gtk::MenuButton::builder()
            .icon_name("open-menu-symbolic")
            .menu_model(&menu)
            .tooltip_text("Main Menu")
            .build();
        sidebar_header.pack_end(&menu_btn);
        sidebar_toolbar.add_top_bar(&sidebar_header);

        // --- Content Page Header ---
        let content_toolbar = adw::ToolbarView::new();
        let content_header = adw::HeaderBar::new();

        let new_btn = gtk::Button::from_icon_name("list-add-symbolic");
        new_btn.set_tooltip_text(Some("New Item (Ctrl+N)"));
        new_btn.add_css_class("suggested-action");

        let gen_btn = gtk::Button::from_icon_name("dialog-password-symbolic");
        gen_btn.set_tooltip_text(Some("Password Generator"));

        let sync_btn = gtk::Button::from_icon_name("view-refresh-symbolic");
        sync_btn.set_tooltip_text(Some("Sync Vault (Ctrl+R)"));

        let lock_btn = gtk::Button::from_icon_name("system-lock-screen-symbolic");
        lock_btn.set_tooltip_text(Some("Lock Vault (Ctrl+L)"));

        content_header.pack_start(&new_btn);
        content_header.pack_start(&gen_btn);
        content_header.pack_end(&lock_btn);
        content_header.pack_end(&sync_btn);
        content_toolbar.add_top_bar(&content_header);

        // Forward references via Rc<RefCell<Option<...>>> for mutual refresh callbacks
        let list_holder: Rc<RefCell<Option<ItemList>>> = Rc::new(RefCell::new(None));
        let detail_holder: Rc<RefCell<Option<ItemDetail>>> = Rc::new(RefCell::new(None));

        // Save / Move / Delete / Toggle Favorite handlers
        let save_account: SaveAccountCallback = {
            let st = state.clone();
            let tx = bg_tx.clone();
            let clip = clipboard.clone();
            Rc::new(move |mut acc, is_new, orig_share_id| {
                let (
                    is_demo,
                    offline_only,
                    client_opt,
                    session_opt,
                    dk,
                    enc_key,
                    trusted_id,
                    readonly_blocked,
                ) = {
                    let s = st.borrow();
                    let Some(active) = &s.active else {
                        return;
                    };
                    let orig_ro = orig_share_id
                        .as_deref()
                        .and_then(|sid| active.vault.share_by_id(sid))
                        .is_some_and(|sh| sh.readonly);
                    let dest_ro = acc
                        .share_id
                        .as_deref()
                        .and_then(|sid| active.vault.share_by_id(sid))
                        .is_some_and(|sh| sh.readonly);
                    let key = acc
                        .share_id
                        .as_deref()
                        .and_then(|sid| active.vault.share_key(sid).copied())
                        .unwrap_or(*active.decryption_key.as_bytes());
                    (
                        active.is_demo,
                        active.offline_only,
                        active.client.clone(),
                        active.session.clone(),
                        active.decryption_key.clone(),
                        key,
                        s.config.trusted_device_id.clone(),
                        orig_ro || dest_ro,
                    )
                };

                if readonly_blocked {
                    clip.show_toast("Cannot save or move items in a read-only shared folder", 3);
                    return;
                }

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
                    let tx = tx.clone();
                    runtime().spawn(async move {
                        let _ = tx
                            .send(BgEvent::AccountSaved {
                                account: Box::new(acc),
                                is_new,
                            })
                            .await;
                    });
                    return;
                }

                if let (Some(client), Some(session)) = (client_opt, session_opt) {
                    let tx = tx.clone();
                    let is_share_move = !is_new && orig_share_id != acc.share_id;
                    runtime().spawn(async move {
                        if is_share_move {
                            match client
                                .move_account_share(
                                    &session,
                                    &enc_key,
                                    &acc,
                                    orig_share_id.as_deref(),
                                )
                                .await
                            {
                                Ok(()) => match client.sync_vault(&session, &dk).await {
                                    Ok((vault, raw_blob)) => {
                                        AppState::persist_cache(&session, &dk, raw_blob, trusted_id);
                                        let _ = tx.send(BgEvent::VaultSynced { vault }).await;
                                    }
                                    Err(e) => {
                                        let _ = tx
                                            .send(BgEvent::Error(format!(
                                                "Item moved, but vault refresh failed: {e}"
                                            )))
                                            .await;
                                    }
                                },
                                Err(e) => {
                                    let _ = tx
                                        .send(BgEvent::Error(format!("Move failed: {e}")))
                                        .await;
                                }
                            }
                        } else {
                            match client.upsert_account(&session, &enc_key, &acc).await {
                                Ok(assigned_id) => {
                                    acc.id = assigned_id;
                                    let _ = tx
                                        .send(BgEvent::AccountSaved {
                                            account: Box::new(acc),
                                            is_new,
                                        })
                                        .await;
                                }
                                Err(e) => {
                                    let _ = tx
                                        .send(BgEvent::Error(format!("Save failed: {e}")))
                                        .await;
                                }
                            }
                        }
                    });
                }
            })
        };

        let delete_account: Rc<dyn Fn(Account)> = {
            let st = state.clone();
            let tx = bg_tx.clone();
            let clip = clipboard.clone();
            Rc::new(move |acc| {
                let (is_demo, offline_only, client_opt, session_opt, is_readonly) = {
                    let s = st.borrow();
                    let Some(active) = &s.active else {
                        return;
                    };
                    (
                        active.is_demo,
                        active.offline_only,
                        active.client.clone(),
                        active.session.clone(),
                        active.vault.is_account_readonly(&acc),
                    )
                };

                if is_readonly {
                    clip.show_toast("Cannot delete items in a read-only shared folder", 3);
                    return;
                }

                let id = acc.id.clone();
                if is_demo || offline_only {
                    let tx = tx.clone();
                    runtime().spawn(async move {
                        let _ = tx.send(BgEvent::AccountDeleted { account_id: id }).await;
                    });
                    return;
                }

                if let (Some(client), Some(session)) = (client_opt, session_opt) {
                    let share_id = acc.share_id.clone();
                    let tx = tx.clone();
                    runtime().spawn(async move {
                        match client
                            .delete_account(&session, &id, share_id.as_deref())
                            .await
                        {
                            Ok(()) => {
                                let _ = tx.send(BgEvent::AccountDeleted { account_id: id }).await;
                            }
                            Err(e) => {
                                let _ =
                                    tx.send(BgEvent::Error(format!("Delete failed: {e}"))).await;
                            }
                        }
                    });
                }
            })
        };

        let root_for_edit = root.clone();
        let on_edit: Rc<dyn Fn(Account)> = {
            let st = state.clone();
            let clip = clipboard.clone();
            let save_cb = save_account.clone();
            Rc::new(move |acc| {
                let (clear_secs, shares, is_readonly) = {
                    let s = st.borrow();
                    let shares = s
                        .active
                        .as_ref()
                        .map(|a| a.vault.shares.clone())
                        .unwrap_or_default();
                    let ro = s
                        .active
                        .as_ref()
                        .is_some_and(|a| a.vault.is_account_readonly(&acc));
                    (s.config.clipboard_clear_seconds, shares, ro)
                };
                if is_readonly {
                    clip.show_toast("Read-only shared folder items cannot be edited", 3);
                    return;
                }
                show_item_editor(
                    &root_for_edit,
                    Some(&acc),
                    &shares,
                    None,
                    clip.clone(),
                    clear_secs,
                    save_cb.clone(),
                );
            })
        };

        let on_toggle_fav: Rc<dyn Fn(Account)> = {
            let save_cb = save_account.clone();
            Rc::new(move |mut acc| {
                let orig_share_id = acc.share_id.clone();
                acc.favorite = !acc.favorite;
                save_cb(acc, false, orig_share_id);
            })
        };

        let item_detail = ItemDetail::new(
            state.clone(),
            clipboard.clone(),
            on_edit,
            delete_account,
            on_toggle_fav,
        );
        *detail_holder.borrow_mut() = Some(item_detail.clone());

        let on_select_item: Rc<dyn Fn(Option<String>)> = {
            let st = state.clone();
            let dh = detail_holder.clone();
            Rc::new(move |id_opt| {
                let acc_opt = {
                    let mut s = st.borrow_mut();
                    s.selected_account_id = id_opt;
                    s.touch_activity();
                    s.selected_account().cloned()
                };
                if let Some(detail) = dh.borrow().as_ref() {
                    match acc_opt {
                        Some(acc) => detail.show_account(&acc),
                        None => detail.clear(),
                    }
                }
            })
        };

        let on_filter_changed: Rc<dyn Fn()> = {
            let lh = list_holder.clone();
            Rc::new(move || {
                if let Some(list) = lh.borrow().as_ref() {
                    list.refresh();
                }
            })
        };

        let item_list = ItemList::new(state.clone(), on_select_item, on_filter_changed);
        *list_holder.borrow_mut() = Some(item_list.clone());

        let on_sidebar_filter: Rc<dyn Fn(SidebarFilter)> = {
            let st = state.clone();
            let lh = list_holder.clone();
            Rc::new(move |filter| {
                {
                    let mut s = st.borrow_mut();
                    s.sidebar_filter = filter;
                    s.touch_activity();
                }
                if let Some(list) = lh.borrow().as_ref() {
                    list.refresh();
                }
            })
        };

        let sidebar = Sidebar::new(on_sidebar_filter);
        sidebar_toolbar.set_content(Some(&sidebar.root));

        let sidebar_page = adw::NavigationPage::builder()
            .title("Vault")
            .child(&sidebar_toolbar)
            .build();
        split_view.set_sidebar(Some(&sidebar_page));

        // Middle list + Right detail paned inside Content Page
        let paned = gtk::Paned::new(Orientation::Horizontal);
        paned.set_start_child(Some(&item_list.root));
        paned.set_end_child(Some(&item_detail.root));
        paned.set_resize_start_child(false);
        paned.set_shrink_start_child(false);
        paned.set_position(320);

        content_toolbar.set_content(Some(&paned));
        let content_page = adw::NavigationPage::builder()
            .title("Items")
            .child(&content_toolbar)
            .build();
        split_view.set_content(Some(&content_page));

        root.append(&split_view);

        let view = Self {
            root,
            sidebar,
            item_list,
            item_detail,
            banner,
            sync_btn,
            state: state.clone(),
            clipboard: clipboard.clone(),
            bg_tx: bg_tx.clone(),
            save_account,
        };

        // Wire HeaderBar buttons
        {
            let v = view.clone();
            new_btn.connect_clicked(move |_| {
                v.open_new_item_dialog();
            });
        }
        {
            let v = view.clone();
            gen_btn.connect_clicked(move |_| v.open_password_generator());
        }
        {
            let v = view.clone();
            view.sync_btn.connect_clicked(move |_| v.trigger_sync());
        }
        {
            let lock_cb = on_lock.clone();
            lock_btn.connect_clicked(move |_| lock_cb());
        }

        // Suppress unused warnings if callers bind via window actions
        let _ = (on_open_prefs, on_sign_out);

        view
    }

    pub fn open_new_item_dialog(&self) {
        let (clear_secs, shares, default_share_id) = {
            let s = self.state.borrow();
            let shares = s
                .active
                .as_ref()
                .map(|a| a.vault.shares.clone())
                .unwrap_or_default();
            // Pre-select the active sidebar shared folder if the user has write access to it.
            let default_sid = match &s.sidebar_filter {
                SidebarFilter::SharedFolder(sid)
                    if shares.iter().any(|sh| sh.id == *sid && !sh.readonly) =>
                {
                    Some(sid.clone())
                }
                _ => None,
            };
            (s.config.clipboard_clear_seconds, shares, default_sid)
        };
        show_item_editor(
            &self.root,
            None,
            &shares,
            default_share_id.as_deref(),
            self.clipboard.clone(),
            clear_secs,
            self.save_account.clone(),
        );
    }

    pub fn open_password_generator(&self) {
        let clear_secs = self.state.borrow().config.clipboard_clear_seconds;
        show_password_generator(&self.root, self.clipboard.clone(), clear_secs, None);
    }

    pub fn trigger_sync(&self) {
        let (is_demo, offline_only, client_opt, session_opt, dk_opt) = {
            let s = self.state.borrow();
            let Some(active) = &s.active else {
                return;
            };
            (
                active.is_demo,
                active.offline_only,
                active.client.clone(),
                active.session.clone(),
                Some(active.decryption_key.clone()),
            )
        };

        if is_demo {
            self.clipboard
                .show_toast("Demo vault is local-only (already up to date)", 2);
            return;
        }
        if offline_only {
            self.clipboard
                .show_toast("Offline mode — sign in online to sync with LastPass", 3);
            return;
        }

        if let (Some(client), Some(session), Some(dk)) = (client_opt, session_opt, dk_opt) {
            self.sync_btn.set_sensitive(false);
            let tx = self.bg_tx.clone();
            let trusted_id = self.state.borrow().config.trusted_device_id.clone();
            runtime().spawn(async move {
                match client.sync_vault(&session, &dk).await {
                    Ok((vault, raw_blob)) => {
                        AppState::persist_cache(&session, &dk, raw_blob, trusted_id);
                        let _ = tx.send(BgEvent::VaultSynced { vault }).await;
                    }
                    Err(e) => {
                        let _ = tx.send(BgEvent::Error(format!("Sync failed: {e}"))).await;
                    }
                }
            });
        }
    }

    /// Refresh sidebar, item list, detail pane, and status banner from `AppState`.
    pub fn refresh_all(&self) {
        self.sync_btn.set_sensitive(true);
        let (banner_text, selected_acc) = {
            let s = self.state.borrow();
            let Some(active) = &s.active else {
                drop(s);
                self.item_detail.clear();
                return;
            };
            self.sidebar.update(&active.vault, &s.sidebar_filter);
            let banner = if active.is_demo {
                Some("Demo Vault — encrypted in-memory sandbox (changes are not sent to LastPass)")
            } else if active.offline_only {
                Some("Offline Read-Only Cache — sign in online to sync changes with LastPass")
            } else {
                None
            };
            (banner, s.selected_account().cloned())
        };

        match banner_text {
            Some(txt) => {
                self.banner.set_text(txt);
                self.banner.set_visible(true);
            }
            None => self.banner.set_visible(false),
        }

        self.item_list.refresh();
        match selected_acc {
            Some(acc) => self.item_detail.show_account(&acc),
            None => self.item_detail.clear(),
        }
    }
}
