use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, Align, Orientation};

use lp_core::{ItemKind, Vault};

use crate::app_state::SidebarFilter;

/// Left navigation sidebar displaying categories, personal folders, and shared folders.
#[derive(Clone)]
pub struct Sidebar {
    pub root: gtk::ScrolledWindow,
    list_box: gtk::ListBox,
    row_filters: Rc<RefCell<Vec<SidebarFilter>>>,
    suppress_signal: Rc<RefCell<bool>>,
}

impl Sidebar {
    pub fn new(on_filter_selected: Rc<dyn Fn(SidebarFilter)>) -> Self {
        let list_box = gtk::ListBox::new();
        list_box.add_css_class("navigation-sidebar");
        list_box.set_selection_mode(gtk::SelectionMode::Single);

        let root = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&list_box)
            .build();

        let row_filters: Rc<RefCell<Vec<SidebarFilter>>> = Rc::new(RefCell::new(Vec::new()));
        let suppress_signal = Rc::new(RefCell::new(false));

        {
            let filters = row_filters.clone();
            let suppress = suppress_signal.clone();
            list_box.connect_row_selected(move |_, row_opt| {
                if *suppress.borrow() {
                    return;
                }
                let Some(row) = row_opt else {
                    return;
                };
                let idx = row.index();
                if idx >= 0 {
                    if let Some(filter) = filters.borrow().get(idx as usize).cloned() {
                        on_filter_selected(filter);
                    }
                }
            });
        }

        Self {
            root,
            list_box,
            row_filters,
            suppress_signal,
        }
    }

    /// Rebuild sidebar rows and counts from the current decrypted vault.
    pub fn update(&self, vault: &Vault, active_filter: &SidebarFilter) {
        *self.suppress_signal.borrow_mut() = true;
        while let Some(child) = self.list_box.first_child() {
            self.list_box.remove(&child);
        }
        self.row_filters.borrow_mut().clear();

        let total = vault.accounts.len();
        let favs = vault.accounts.iter().filter(|a| a.favorite).count();
        let logins = vault
            .accounts
            .iter()
            .filter(|a| a.kind == ItemKind::Login)
            .count();
        let notes = vault
            .accounts
            .iter()
            .filter(|a| a.is_secure_note && a.kind != ItemKind::PaymentCard)
            .count();
        let cards = vault
            .accounts
            .iter()
            .filter(|a| a.kind == ItemKind::PaymentCard)
            .count();
        let totps = vault
            .accounts
            .iter()
            .filter(|a| a.totp_secret.is_some())
            .count();

        let categories = [
            (SidebarFilter::All, "All Items", "view-list-symbolic", total),
            (SidebarFilter::Favorites, "Favorites", "starred-symbolic", favs),
            (SidebarFilter::Logins, "Logins", "dialog-password-symbolic", logins),
            (SidebarFilter::SecureNotes, "Secure Notes", "document-edit-symbolic", notes),
            (SidebarFilter::PaymentCards, "Payment Cards", "credit-card-symbolic", cards),
            (SidebarFilter::TotpOnly, "2FA Codes", "preferences-system-time-symbolic", totps),
        ];

        for (filter, title, icon, count) in categories {
            self.append_item(filter, title, icon, count, active_filter);
        }

        let folders = vault.personal_folders();
        if !folders.is_empty() {
            self.append_section_header("Folders");
            for folder in folders {
                let count = vault
                    .accounts
                    .iter()
                    .filter(|a| a.share_id.is_none() && a.group == folder)
                    .count();
                self.append_item(
                    SidebarFilter::Folder(folder.clone()),
                    &folder,
                    "folder-symbolic",
                    count,
                    active_filter,
                );
            }
        }

        if !vault.shares.is_empty() {
            self.append_section_header("Shared Folders");
            for share in &vault.shares {
                let count = vault
                    .accounts
                    .iter()
                    .filter(|a| a.share_id.as_deref() == Some(share.id.as_str()))
                    .count();
                self.append_item_with_badge(
                    SidebarFilter::SharedFolder(share.id.clone()),
                    &share.name,
                    "folder-publicshare-symbolic",
                    count,
                    active_filter,
                    share.readonly,
                );
            }
        }

        *self.suppress_signal.borrow_mut() = false;
    }

    fn append_section_header(&self, title: &str) {
        let label = gtk::Label::new(Some(title));
        label.set_xalign(0.0);
        label.add_css_class("heading");
        label.add_css_class("dim-label");
        label.set_margin_top(14);
        label.set_margin_bottom(4);
        label.set_margin_start(8);

        let row = gtk::ListBoxRow::builder()
            .selectable(false)
            .activatable(false)
            .child(&label)
            .build();
        self.list_box.append(&row);
        self.row_filters.borrow_mut().push(SidebarFilter::All);
    }

    fn append_item(
        &self,
        filter: SidebarFilter,
        title: &str,
        icon_name: &str,
        count: usize,
        active_filter: &SidebarFilter,
    ) {
        self.append_item_with_badge(filter, title, icon_name, count, active_filter, false);
    }

    fn append_item_with_badge(
        &self,
        filter: SidebarFilter,
        title: &str,
        icon_name: &str,
        count: usize,
        active_filter: &SidebarFilter,
        readonly: bool,
    ) {
        let hbox = gtk::Box::new(Orientation::Horizontal, 10);
        hbox.set_margin_top(6);
        hbox.set_margin_bottom(6);
        hbox.set_margin_start(6);
        hbox.set_margin_end(6);

        let icon = gtk::Image::from_icon_name(icon_name);
        let label = gtk::Label::new(Some(title));
        label.set_xalign(0.0);
        label.set_hexpand(true);
        label.set_ellipsize(gtk::pango::EllipsizeMode::End);

        hbox.append(&icon);
        hbox.append(&label);

        if readonly {
            let lock_icon = gtk::Image::from_icon_name("changes-prevent-symbolic");
            lock_icon.add_css_class("dim-label");
            lock_icon.set_tooltip_text(Some("Read-only shared folder"));
            hbox.append(&lock_icon);
        }

        let count_lbl = gtk::Label::new(Some(&count.to_string()));
        count_lbl.add_css_class("dim-label");
        count_lbl.add_css_class("caption");
        count_lbl.set_valign(Align::Center);
        hbox.append(&count_lbl);

        let row = gtk::ListBoxRow::builder().child(&hbox).build();
        if readonly {
            row.set_tooltip_text(Some(&format!("{title} (Read-only)")));
        }
        let is_selected = &filter == active_filter;
        self.list_box.append(&row);
        self.row_filters.borrow_mut().push(filter);
        if is_selected {
            self.list_box.select_row(Some(&row));
        }
    }
}
