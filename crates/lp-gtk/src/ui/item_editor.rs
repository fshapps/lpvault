use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, Align, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::{Account, ItemKind, SecretString, SharedFolder};

use crate::clipboard::ClipboardManager;
use crate::ui::password_gen::show_password_generator;

pub type SaveAccountCallback = Rc<dyn Fn(Account, bool /* is_new */, Option<String> /* orig_share_id */)>;

/// Present a modal `AdwDialog` to create a new vault item or edit an existing one,
/// with support for selecting or moving between the Personal Vault and writable Shared Folders.
pub fn show_item_editor(
    parent: &impl IsA<gtk::Widget>,
    existing: Option<&Account>,
    shares: &[SharedFolder],
    default_share_id: Option<&str>,
    clipboard: ClipboardManager,
    clear_secs: u32,
    on_save: SaveAccountCallback,
) {
    let is_new = existing.is_none();
    let orig_share_id = existing.and_then(|a| a.share_id.clone());

    let dialog = adw::Dialog::builder()
        .title(if is_new { "New Vault Item" } else { "Edit Vault Item" })
        .content_width(500)
        .content_height(660)
        .build();

    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();

    let cancel_btn = gtk::Button::with_label("Cancel");
    let save_btn = gtk::Button::with_label("Save");
    save_btn.add_css_class("suggested-action");

    header.pack_start(&cancel_btn);
    header.pack_end(&save_btn);
    toolbar.add_top_bar(&header);

    let body = gtk::Box::new(Orientation::Vertical, 16);
    body.set_margin_top(16);
    body.set_margin_bottom(24);
    body.set_margin_start(18);
    body.set_margin_end(18);

    let basics_group = adw::PreferencesGroup::builder()
        .title("General")
        .build();

    let kind_row = adw::ComboRow::builder()
        .title("Item Type")
        .model(&gtk::StringList::new(&["Login", "Secure Note"]))
        .build();
    if let Some(acc) = existing {
        kind_row.set_selected(if acc.is_secure_note { 1 } else { 0 });
    }

    // Build Vault / Shared Folder selector: index 0 = Personal Vault, 1.. = writable shared folders
    // (plus the item's current share if it's already in one).
    let mut vault_choices: Vec<(Option<String>, String)> =
        vec![(None, "Personal Vault".to_string())];
    for share in shares {
        if !share.readonly || orig_share_id.as_deref() == Some(share.id.as_str()) {
            let label = if share.readonly {
                format!("{} (Read-Only)", share.name)
            } else {
                share.name.clone()
            };
            vault_choices.push((Some(share.id.clone()), label));
        }
    }
    let choice_labels: Vec<&str> = vault_choices.iter().map(|(_, l)| l.as_str()).collect();
    let vault_row = adw::ComboRow::builder()
        .title("Vault / Shared Folder")
        .model(&gtk::StringList::new(&choice_labels))
        .build();

    let initial_share_id = orig_share_id.as_deref().or(default_share_id);
    if let Some(target_sid) = initial_share_id {
        if let Some(pos) = vault_choices
            .iter()
            .position(|(sid, _)| sid.as_deref() == Some(target_sid))
        {
            vault_row.set_selected(pos as u32);
        }
    }
    // Only show the Vault / Shared Folder picker when the user has at least one shared folder.
    let show_vault_picker = vault_choices.len() > 1;
    vault_row.set_visible(show_vault_picker);

    let name_row = adw::EntryRow::builder()
        .title("Name")
        .text(existing.map(|a| a.name.as_str()).unwrap_or(""))
        .build();

    let folder_row = adw::EntryRow::builder()
        .title("Subfolder / Group")
        .text(existing.map(|a| a.group.as_str()).unwrap_or(""))
        .build();

    let url_row = adw::EntryRow::builder()
        .title("Website URL")
        .text(
            existing
                .filter(|a| a.url != "http://sn")
                .map(|a| a.url.as_str())
                .unwrap_or(""),
        )
        .build();

    basics_group.add(&kind_row);
    basics_group.add(&vault_row);
    basics_group.add(&name_row);
    basics_group.add(&folder_row);
    basics_group.add(&url_row);
    body.append(&basics_group);

    let creds_group = adw::PreferencesGroup::builder()
        .title("Credentials & 2FA")
        .build();

    let username_row = adw::EntryRow::builder()
        .title("Username")
        .text(existing.map(|a| a.username.as_str()).unwrap_or(""))
        .build();

    let password_row = adw::PasswordEntryRow::builder()
        .title("Password")
        .text(existing.map(|a| a.password.expose()).unwrap_or(""))
        .build();

    let gen_btn = gtk::Button::from_icon_name("view-refresh-symbolic");
    gen_btn.set_valign(Align::Center);
    gen_btn.add_css_class("flat");
    gen_btn.set_tooltip_text(Some("Generate Strong Password"));
    {
        let pw_row = password_row.clone();
        let clip = clipboard.clone();
        let dialog_ref = dialog.clone();
        gen_btn.connect_clicked(move |_| {
            let pw_target = pw_row.clone();
            show_password_generator(
                &dialog_ref,
                clip.clone(),
                clear_secs,
                Some(Rc::new(move |generated| {
                    pw_target.set_text(&generated);
                })),
            );
        });
    }
    password_row.add_suffix(&gen_btn);

    let totp_row = adw::EntryRow::builder()
        .title("TOTP Secret or otpauth:// URI")
        .text(
            existing
                .and_then(|a| a.totp_secret.as_ref())
                .map(|s| s.expose())
                .unwrap_or(""),
        )
        .build();

    creds_group.add(&username_row);
    creds_group.add(&password_row);
    creds_group.add(&totp_row);
    body.append(&creds_group);

    // Notes
    let notes_group = adw::PreferencesGroup::builder()
        .title("Notes")
        .build();
    let text_view = gtk::TextView::builder()
        .wrap_mode(gtk::WrapMode::WordChar)
        .height_request(120)
        .top_margin(10)
        .bottom_margin(10)
        .left_margin(12)
        .right_margin(12)
        .build();
    if let Some(acc) = existing {
        text_view.buffer().set_text(acc.note.expose());
    }
    let notes_frame = gtk::Frame::builder().child(&text_view).build();
    notes_group.add(&notes_frame);
    body.append(&notes_group);

    // Options
    let opts_group = adw::PreferencesGroup::new();
    let fav_row = adw::SwitchRow::builder()
        .title("Favorite")
        .active(existing.map(|a| a.favorite).unwrap_or(false))
        .build();
    let reprompt_row = adw::SwitchRow::builder()
        .title("Require Master Password Re-Prompt")
        .active(existing.map(|a| a.pw_protect).unwrap_or(false))
        .build();
    opts_group.add(&fav_row);
    opts_group.add(&reprompt_row);
    body.append(&opts_group);

    let scrolled = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&body)
        .build();
    toolbar.set_content(Some(&scrolled));
    dialog.set_child(Some(&toolbar));

    {
        let dlg = dialog.downgrade();
        cancel_btn.connect_clicked(move |_| {
            if let Some(d) = dlg.upgrade() {
                d.close();
            }
        });
    }

    let existing_cloned = existing.cloned();
    let share_names: Vec<(Option<String>, Option<String>)> = vault_choices
        .iter()
        .map(|(sid, _)| {
            let name = sid.as_deref().and_then(|id| {
                shares
                    .iter()
                    .find(|s| s.id == id)
                    .map(|s| s.name.clone())
            });
            (sid.clone(), name)
        })
        .collect();
    {
        let dlg = dialog.downgrade();
        save_btn.connect_clicked(move |_| {
            let name = name_row.text().trim().to_string();
            if name.is_empty() {
                name_row.grab_focus();
                return;
            }
            let is_sn = kind_row.selected() == 1;
            let buf = text_view.buffer();
            let note_text = buf
                .text(&buf.start_iter(), &buf.end_iter(), false)
                .to_string();
            let totp_text = totp_row.text().trim().to_string();
            let url_text = url_row.text().trim().to_string();

            let mut acc = existing_cloned
                .clone()
                .unwrap_or_else(|| Account::new_login(&name, "", "", ""));
            acc.name = name;
            acc.group = folder_row.text().trim().to_string();
            if let Some((sid, sname)) = share_names.get(vault_row.selected() as usize) {
                acc.share_id = sid.clone();
                acc.share_name = sname.clone();
            }
            acc.url = if is_sn && url_text.is_empty() {
                "http://sn".to_string()
            } else {
                url_text
            };
            acc.username = username_row.text().trim().to_string();
            acc.password = SecretString::new(password_row.text().to_string());
            acc.note = SecretString::new(note_text);
            acc.totp_secret = if totp_text.is_empty() {
                None
            } else {
                Some(SecretString::new(totp_text))
            };
            acc.favorite = fav_row.is_active();
            acc.pw_protect = reprompt_row.is_active();
            acc.is_secure_note = is_sn;
            acc.kind = if is_sn {
                lp_core::blob::parse_structured_note(acc.note.expose()).item_kind()
            } else {
                ItemKind::Login
            };

            on_save(acc, is_new, orig_share_id.clone());
            if let Some(d) = dlg.upgrade() {
                d.close();
            }
        });
    }

    dialog.present(Some(parent));
}
