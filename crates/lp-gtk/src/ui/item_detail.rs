use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use gtk4::prelude::*;
use gtk4::{self as gtk, glib, Align, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::blob::{parse_structured_note, StructuredNote};
use lp_core::{estimate_entropy_bits, Account, PasswordStrength, TotpConfig};

use crate::app_state::AppState;
use crate::clipboard::ClipboardManager;
use crate::ui::item_list::monogram_for_account;

/// Right-hand detail pane displaying credentials, live 2FA TOTP countdown, structured notes,
/// and quick copy / edit / delete controls.
#[derive(Clone)]
pub struct ItemDetail {
    pub root: gtk::Stack,
    content_box: gtk::Box,
    totp_timer: Rc<RefCell<Option<glib::SourceId>>>,
    state: Rc<RefCell<AppState>>,
    clipboard: ClipboardManager,
    on_edit: Rc<dyn Fn(Account)>,
    on_delete: Rc<dyn Fn(Account)>,
    on_toggle_favorite: Rc<dyn Fn(Account)>,
}

impl ItemDetail {
    pub fn new(
        state: Rc<RefCell<AppState>>,
        clipboard: ClipboardManager,
        on_edit: Rc<dyn Fn(Account)>,
        on_delete: Rc<dyn Fn(Account)>,
        on_toggle_favorite: Rc<dyn Fn(Account)>,
    ) -> Self {
        let root = gtk::Stack::new();
        root.set_hexpand(true);
        root.set_vexpand(true);

        let empty_page = adw::StatusPage::builder()
            .icon_name("security-high-symbolic")
            .title("Select an Item")
            .description("Choose an account or secure note from your vault, or press Ctrl+N to create one.")
            .build();
        root.add_named(&empty_page, Some("empty"));

        let content_box = gtk::Box::new(Orientation::Vertical, 18);
        content_box.set_margin_top(20);
        content_box.set_margin_bottom(28);
        content_box.set_margin_start(22);
        content_box.set_margin_end(22);

        let clamp = adw::Clamp::builder()
            .maximum_size(680)
            .child(&content_box)
            .build();

        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&clamp)
            .build();
        root.add_named(&scrolled, Some("detail"));
        root.set_visible_child_name("empty");

        Self {
            root,
            content_box,
            totp_timer: Rc::new(RefCell::new(None)),
            state,
            clipboard,
            on_edit,
            on_delete,
            on_toggle_favorite,
        }
    }

    /// Stop any active TOTP countdown timer and reset to the empty placeholder.
    pub fn clear(&self) {
        self.stop_totp_timer();
        while let Some(child) = self.content_box.first_child() {
            self.content_box.remove(&child);
        }
        self.root.set_visible_child_name("empty");
    }

    fn stop_totp_timer(&self) {
        if let Some(source_id) = self.totp_timer.borrow_mut().take() {
            source_id.remove();
        }
    }

    /// Render the selected account in the detail pane.
    pub fn show_account(&self, acc: &Account) {
        self.stop_totp_timer();
        while let Some(child) = self.content_box.first_child() {
            self.content_box.remove(&child);
        }

        let (clear_secs, is_readonly) = {
            let st = self.state.borrow();
            let ro = st
                .active
                .as_ref()
                .is_some_and(|a| a.vault.is_account_readonly(acc));
            (st.config.clipboard_clear_seconds, ro)
        };

        // --- Header Card ---
        let header_row = gtk::Box::new(Orientation::Horizontal, 14);

        let avatar = gtk::Label::new(Some(&monogram_for_account(acc)));
        avatar.add_css_class("lp-monogram");
        avatar.set_size_request(48, 48);
        avatar.set_halign(Align::Center);
        avatar.set_valign(Align::Center);

        let title_col = gtk::Box::new(Orientation::Vertical, 4);
        title_col.set_hexpand(true);
        title_col.set_valign(Align::Center);

        let title = gtk::Label::new(Some(if acc.name.is_empty() {
            "(Untitled)"
        } else {
            &acc.name
        }));
        title.set_xalign(0.0);
        title.set_wrap(true);
        title.add_css_class("title-2");

        let pills = gtk::Box::new(Orientation::Horizontal, 6);
        let kind_pill = gtk::Label::new(Some(acc.kind.label()));
        kind_pill.add_css_class("lp-badge");
        pills.append(&kind_pill);

        let folder = acc.display_folder();
        if !folder.is_empty() {
            let folder_pill = gtk::Label::new(Some(&folder));
            folder_pill.add_css_class(if acc.share_id.is_some() {
                "lp-share-badge"
            } else {
                "lp-badge"
            });
            pills.append(&folder_pill);
        }

        if is_readonly {
            let ro_pill = gtk::Label::new(Some("Read-Only"));
            ro_pill.add_css_class("lp-readonly-badge");
            pills.append(&ro_pill);
        }

        title_col.append(&title);
        title_col.append(&pills);

        // Action buttons (Favorite, Edit, Delete)
        let actions = gtk::Box::new(Orientation::Horizontal, 6);
        actions.set_valign(Align::Center);

        let fav_btn = gtk::Button::from_icon_name(if acc.favorite {
            "starred-symbolic"
        } else {
            "non-starred-symbolic"
        });
        fav_btn.set_tooltip_text(Some(if is_readonly {
            "Read-only shared folder item cannot be modified"
        } else {
            "Toggle Favorite"
        }));
        fav_btn.add_css_class("flat");
        fav_btn.set_sensitive(!is_readonly);
        {
            let acc_clone = acc.clone();
            let cb = self.on_toggle_favorite.clone();
            fav_btn.connect_clicked(move |_| cb(acc_clone.clone()));
        }

        let edit_btn = gtk::Button::from_icon_name("document-edit-symbolic");
        edit_btn.set_tooltip_text(Some(if is_readonly {
            "Read-only shared folder item cannot be edited"
        } else {
            "Edit Item"
        }));
        edit_btn.set_sensitive(!is_readonly);
        {
            let acc_clone = acc.clone();
            let cb = self.on_edit.clone();
            edit_btn.connect_clicked(move |_| cb(acc_clone.clone()));
        }

        let del_btn = gtk::Button::from_icon_name("user-trash-symbolic");
        del_btn.set_tooltip_text(Some(if is_readonly {
            "Read-only shared folder item cannot be deleted"
        } else {
            "Delete Item"
        }));
        del_btn.add_css_class("destructive-action");
        del_btn.set_sensitive(!is_readonly);
        {
            let acc_clone = acc.clone();
            let cb = self.on_delete.clone();
            let parent = self.root.clone();
            del_btn.connect_clicked(move |_| {
                let confirm = adw::AlertDialog::builder()
                    .heading("Delete Vault Item?")
                    .body(format!(
                        "“{}” will be permanently deleted from your LastPass vault.",
                        acc_clone.name
                    ))
                    .build();
                confirm.add_responses(&[("cancel", "Cancel"), ("delete", "Delete")]);
                confirm.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
                confirm.set_default_response(Some("cancel"));
                let acc_inner = acc_clone.clone();
                let cb_inner = cb.clone();
                confirm.connect_response(None, move |_, resp| {
                    if resp == "delete" {
                        cb_inner(acc_inner.clone());
                    }
                });
                confirm.present(Some(&parent));
            });
        }

        actions.append(&fav_btn);
        actions.append(&edit_btn);
        actions.append(&del_btn);

        header_row.append(&avatar);
        header_row.append(&title_col);
        header_row.append(&actions);
        self.content_box.append(&header_row);

        // --- Credentials Group ---
        let has_creds = !acc.username.is_empty()
            || !acc.password.is_empty()
            || (!acc.url.is_empty() && acc.url != "http://sn");
        if has_creds {
            let creds_group = adw::PreferencesGroup::builder()
                .title("Credentials")
                .build();

            if !acc.username.is_empty() {
                let row = adw::ActionRow::builder()
                    .title("Username")
                    .subtitle(&acc.username)
                    .subtitle_selectable(true)
                    .build();
                let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
                copy_btn.set_valign(Align::Center);
                copy_btn.add_css_class("flat");
                copy_btn.set_tooltip_text(Some("Copy Username (Ctrl+Shift+C)"));
                let user = acc.username.clone();
                let clip = self.clipboard.clone();
                copy_btn.connect_clicked(move |_| clip.copy_plain("Username", &user));
                row.add_suffix(&copy_btn);
                creds_group.add(&row);
            }

            if !acc.password.is_empty() {
                let pw_plain = acc.password.expose().to_string();
                let masked = "•".repeat(pw_plain.chars().count().clamp(8, 24));
                let bits = estimate_entropy_bits(&pw_plain);
                let strength = PasswordStrength::from_entropy(bits);

                let row = adw::ActionRow::builder()
                    .title("Password")
                    .subtitle(&masked)
                    .subtitle_selectable(true)
                    .build();
                row.add_css_class("lp-mono");

                let strength_lbl = gtk::Label::new(Some(strength.label()));
                strength_lbl.set_valign(Align::Center);
                strength_lbl.add_css_class("caption");
                strength_lbl.add_css_class(match strength {
                    PasswordStrength::Weak => "lp-strength-weak",
                    PasswordStrength::Fair => "lp-strength-fair",
                    PasswordStrength::Good => "lp-strength-good",
                    PasswordStrength::Strong | PasswordStrength::Excellent => "lp-strength-strong",
                });

                let revealed = Rc::new(RefCell::new(false));
                let reveal_btn = gtk::Button::from_icon_name("view-reveal-symbolic");
                reveal_btn.set_valign(Align::Center);
                reveal_btn.add_css_class("flat");
                reveal_btn.set_tooltip_text(Some("Reveal / Hide Password"));
                {
                    let row = row.clone();
                    let pw = pw_plain.clone();
                    let m = masked.clone();
                    let rev = revealed.clone();
                    reveal_btn.connect_clicked(move |btn| {
                        let mut is_rev = rev.borrow_mut();
                        *is_rev = !*is_rev;
                        if *is_rev {
                            row.set_subtitle(&pw);
                            btn.set_icon_name("view-conceal-symbolic");
                        } else {
                            row.set_subtitle(&m);
                            btn.set_icon_name("view-reveal-symbolic");
                        }
                    });
                }

                let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
                copy_btn.set_valign(Align::Center);
                copy_btn.add_css_class("flat");
                copy_btn.set_tooltip_text(Some("Copy Password (Ctrl+C)"));
                {
                    let pw = pw_plain.clone();
                    let clip = self.clipboard.clone();
                    copy_btn.connect_clicked(move |_| clip.copy_secret("Password", &pw, clear_secs));
                }

                row.add_suffix(&strength_lbl);
                row.add_suffix(&reveal_btn);
                row.add_suffix(&copy_btn);
                creds_group.add(&row);
            }

            if !acc.url.is_empty() && acc.url != "http://sn" {
                let row = adw::ActionRow::builder()
                    .title("Website")
                    .subtitle(&acc.url)
                    .subtitle_selectable(true)
                    .build();

                let open_btn = gtk::Button::from_icon_name("adw-external-link-symbolic");
                open_btn.set_valign(Align::Center);
                open_btn.add_css_class("flat");
                open_btn.set_tooltip_text(Some("Open in Browser"));
                let url_open = acc.url.clone();
                let root_ref = self.root.clone();
                open_btn.connect_clicked(move |_| {
                    let launcher = gtk::UriLauncher::new(&url_open);
                    let win = root_ref
                        .root()
                        .and_then(|r| r.downcast::<gtk::Window>().ok());
                    launcher.launch(win.as_ref(), None::<&gtk::gio::Cancellable>, |_| {});
                });

                let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
                copy_btn.set_valign(Align::Center);
                copy_btn.add_css_class("flat");
                copy_btn.set_tooltip_text(Some("Copy URL"));
                let url_copy = acc.url.clone();
                let clip = self.clipboard.clone();
                copy_btn.connect_clicked(move |_| clip.copy_plain("URL", &url_copy));

                row.add_suffix(&open_btn);
                row.add_suffix(&copy_btn);
                creds_group.add(&row);
            }

            self.content_box.append(&creds_group);
        }

        // --- Live TOTP 2FA Group ---
        if let Some(totp_secret) = &acc.totp_secret {
            if let Ok(cfg) = TotpConfig::parse(totp_secret.expose()) {
                self.append_totp_group(cfg, clear_secs);
            }
        }

        // --- Structured Secure Note Fields & Freeform Notes ---
        if !acc.note.is_empty() {
            let parsed = parse_structured_note(acc.note.expose());
            if !parsed.fields.is_empty() {
                let group_title = parsed
                    .note_type
                    .clone()
                    .unwrap_or_else(|| "Details".to_string());
                let fields_group = adw::PreferencesGroup::builder()
                    .title(&group_title)
                    .build();

                for (k, v) in parsed.fields {
                    let sensitive = StructuredNote::is_sensitive_field(&k);
                    let masked = "•".repeat(v.chars().count().clamp(6, 20));
                    let row = adw::ActionRow::builder()
                        .title(&k)
                        .subtitle(if sensitive { &masked } else { &v })
                        .subtitle_selectable(true)
                        .build();

                    if sensitive {
                        let rev = Rc::new(RefCell::new(false));
                        let reveal_btn = gtk::Button::from_icon_name("view-reveal-symbolic");
                        reveal_btn.set_valign(Align::Center);
                        reveal_btn.add_css_class("flat");
                        let row_c = row.clone();
                        let val_c = v.clone();
                        let mask_c = masked.clone();
                        reveal_btn.connect_clicked(move |btn| {
                            let mut r = rev.borrow_mut();
                            *r = !*r;
                            if *r {
                                row_c.set_subtitle(&val_c);
                                btn.set_icon_name("view-conceal-symbolic");
                            } else {
                                row_c.set_subtitle(&mask_c);
                                btn.set_icon_name("view-reveal-symbolic");
                            }
                        });
                        row.add_suffix(&reveal_btn);
                    }

                    let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
                    copy_btn.set_valign(Align::Center);
                    copy_btn.add_css_class("flat");
                    let clip = self.clipboard.clone();
                    let label_k = k.clone();
                    let val_c = v.clone();
                    copy_btn.connect_clicked(move |_| {
                        if sensitive {
                            clip.copy_secret(&label_k, &val_c, clear_secs);
                        } else {
                            clip.copy_plain(&label_k, &val_c);
                        }
                    });
                    row.add_suffix(&copy_btn);
                    fields_group.add(&row);
                }

                self.content_box.append(&fields_group);
            }

            if !parsed.freeform_notes.is_empty() {
                let notes_group = adw::PreferencesGroup::builder()
                    .title("Notes")
                    .build();
                let card = gtk::Box::new(Orientation::Vertical, 0);
                card.add_css_class("card");
                let lbl = gtk::Label::new(Some(&parsed.freeform_notes));
                lbl.set_xalign(0.0);
                lbl.set_wrap(true);
                lbl.set_selectable(true);
                lbl.set_margin_top(12);
                lbl.set_margin_bottom(12);
                lbl.set_margin_start(14);
                lbl.set_margin_end(14);
                card.append(&lbl);
                notes_group.add(&card);
                self.content_box.append(&notes_group);
            }
        }

        // --- Custom Form Fields ---
        if !acc.custom_fields.is_empty() {
            let cf_group = adw::PreferencesGroup::builder()
                .title("Custom Fields")
                .build();
            for field in &acc.custom_fields {
                let row = adw::ActionRow::builder()
                    .title(&field.name)
                    .subtitle(field.value.expose())
                    .subtitle_selectable(true)
                    .build();
                cf_group.add(&row);
            }
            self.content_box.append(&cf_group);
        }

        // --- Attachments Metadata ---
        if !acc.attachments.is_empty() {
            let att_group = adw::PreferencesGroup::builder()
                .title("Attachments")
                .build();
            for att in &acc.attachments {
                let row = adw::ActionRow::builder()
                    .title(&att.filename)
                    .subtitle(format!("{} · {} bytes", att.mime_type, att.size))
                    .build();
                att_group.add(&row);
            }
            self.content_box.append(&att_group);
        }

        self.root.set_visible_child_name("detail");
    }

    fn append_totp_group(&self, cfg: TotpConfig, clear_secs: u32) {
        let group = adw::PreferencesGroup::builder()
            .title("One-Time Password (2FA)")
            .build();

        let card = gtk::Box::new(Orientation::Vertical, 8);
        card.add_css_class("card");

        let inner = gtk::Box::new(Orientation::Vertical, 8);
        inner.set_margin_top(12);
        inner.set_margin_bottom(12);
        inner.set_margin_start(14);
        inner.set_margin_end(14);

        let top = gtk::Box::new(Orientation::Horizontal, 12);
        let code_label = gtk::Label::new(None);
        code_label.add_css_class("lp-totp-code");
        code_label.set_xalign(0.0);
        code_label.set_hexpand(true);

        let rem_label = gtk::Label::new(None);
        rem_label.add_css_class("dim-label");
        rem_label.add_css_class("caption");
        rem_label.set_valign(Align::Center);

        let copy_btn = gtk::Button::from_icon_name("edit-copy-symbolic");
        copy_btn.add_css_class("flat");
        copy_btn.set_tooltip_text(Some("Copy 2FA Code"));

        let progress = gtk::ProgressBar::new();

        top.append(&code_label);
        top.append(&rem_label);
        top.append(&copy_btn);
        inner.append(&top);
        inner.append(&progress);
        card.append(&inner);
        group.add(&card);
        self.content_box.append(&group);

        let update_ui = {
            let cfg = cfg.clone();
            let code_label = code_label.clone();
            let rem_label = rem_label.clone();
            let progress = progress.clone();
            move || {
                if let Ok(code) = cfg.generate_now() {
                    code_label.set_text(&code.formatted());
                    rem_label.set_text(&format!("{}s", code.remaining_secs));
                    progress.set_fraction(code.remaining_secs as f64 / code.period as f64);
                }
            }
        };
        update_ui();

        {
            let cfg_copy = cfg.clone();
            let clip = self.clipboard.clone();
            copy_btn.connect_clicked(move |_| {
                if let Ok(code) = cfg_copy.generate_now() {
                    clip.copy_secret("2FA code", &code.code, clear_secs);
                }
            });
        }

        let source_id = glib::timeout_add_local(Duration::from_secs(1), move || {
            update_ui();
            glib::ControlFlow::Continue
        });
        *self.totp_timer.borrow_mut() = Some(source_id);
    }
}
