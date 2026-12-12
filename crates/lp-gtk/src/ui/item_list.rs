use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, gio, Align, Orientation};

use lp_core::{Account, ItemKind};

use crate::app_state::{AppState, SidebarFilter, SortOrder};

/// Virtualized middle item list backed by `gtk::ListView` + `gio::ListStore`,
/// capable of scrolling thousands of vault items smoothly.
#[derive(Clone)]
pub struct ItemList {
    pub root: gtk::Box,
    pub search_entry: gtk::SearchEntry,
    store: gio::ListStore,
    selection: gtk::SingleSelection,
    count_label: gtk::Label,
    state: Rc<RefCell<AppState>>,
    suppress_select: Rc<RefCell<bool>>,
}

impl ItemList {
    pub fn new(
        state: Rc<RefCell<AppState>>,
        on_select: Rc<dyn Fn(Option<String>)>,
        on_filter_changed: Rc<dyn Fn()>,
    ) -> Self {
        let root = gtk::Box::new(Orientation::Vertical, 0);
        root.set_size_request(280, -1);

        // Search + Sort bar
        let top_bar = gtk::Box::new(Orientation::Vertical, 6);
        top_bar.set_margin_top(10);
        top_bar.set_margin_bottom(8);
        top_bar.set_margin_start(10);
        top_bar.set_margin_end(10);

        let search_entry = gtk::SearchEntry::builder()
            .placeholder_text("Search vault (Ctrl+F)")
            .hexpand(true)
            .build();

        let sub_row = gtk::Box::new(Orientation::Horizontal, 8);
        let count_label = gtk::Label::new(Some("0 items"));
        count_label.add_css_class("dim-label");
        count_label.add_css_class("caption");
        count_label.set_hexpand(true);
        count_label.set_xalign(0.0);

        let sort_dropdown = gtk::DropDown::from_strings(&[
            "Name (A–Z)",
            "Name (Z–A)",
            "Recently Modified",
        ]);
        sort_dropdown.set_valign(Align::Center);

        sub_row.append(&count_label);
        sub_row.append(&sort_dropdown);

        top_bar.append(&search_entry);
        top_bar.append(&sub_row);
        root.append(&top_bar);
        root.append(&gtk::Separator::new(Orientation::Horizontal));

        let store = gio::ListStore::new::<gtk::StringObject>();
        let selection = gtk::SingleSelection::new(Some(store.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);

        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, list_item| {
            let list_item = list_item
                .downcast_ref::<gtk::ListItem>()
                .expect("ListItem expected");

            let row = gtk::Box::new(Orientation::Horizontal, 10);
            row.set_margin_top(8);
            row.set_margin_bottom(8);
            row.set_margin_start(10);
            row.set_margin_end(10);

            let monogram = gtk::Label::new(None);
            monogram.add_css_class("lp-monogram");
            monogram.set_halign(Align::Center);
            monogram.set_valign(Align::Center);
            monogram.set_width_chars(2);

            let text_col = gtk::Box::new(Orientation::Vertical, 2);
            text_col.set_hexpand(true);
            text_col.set_valign(Align::Center);

            let title = gtk::Label::new(None);
            title.set_xalign(0.0);
            title.set_ellipsize(gtk::pango::EllipsizeMode::End);
            title.add_css_class("heading");

            let subtitle = gtk::Label::new(None);
            subtitle.set_xalign(0.0);
            subtitle.set_ellipsize(gtk::pango::EllipsizeMode::End);
            subtitle.add_css_class("dim-label");
            subtitle.add_css_class("caption");

            text_col.append(&title);
            text_col.append(&subtitle);

            let badges = gtk::Box::new(Orientation::Horizontal, 4);
            badges.set_valign(Align::Center);

            let totp_icon = gtk::Image::from_icon_name("preferences-system-time-symbolic");
            totp_icon.set_tooltip_text(Some("Has 2FA TOTP"));
            totp_icon.add_css_class("dim-label");

            let star_icon = gtk::Image::from_icon_name("starred-symbolic");
            star_icon.set_tooltip_text(Some("Favorite"));
            star_icon.add_css_class("accent");

            badges.append(&totp_icon);
            badges.append(&star_icon);

            row.append(&monogram);
            row.append(&text_col);
            row.append(&badges);

            list_item.set_child(Some(&row));
        });

        {
            let st = state.clone();
            factory.connect_bind(move |_, list_item| {
                let list_item = list_item
                    .downcast_ref::<gtk::ListItem>()
                    .expect("ListItem expected");
                let Some(obj) = list_item
                    .item()
                    .and_then(|o| o.downcast::<gtk::StringObject>().ok())
                else {
                    return;
                };
                let id = obj.string();
                let Some(row) = list_item
                    .child()
                    .and_then(|w| w.downcast::<gtk::Box>().ok())
                else {
                    return;
                };

                let s = st.borrow();
                let Some(acc) = s
                    .active
                    .as_ref()
                    .and_then(|a| a.vault.accounts.iter().find(|acc| acc.id == id.as_str()))
                else {
                    return;
                };

                let monogram = row
                    .first_child()
                    .and_then(|w| w.downcast::<gtk::Label>().ok());
                let text_col = monogram
                    .as_ref()
                    .and_then(|w| w.next_sibling())
                    .and_then(|w| w.downcast::<gtk::Box>().ok());
                let badges = text_col
                    .as_ref()
                    .and_then(|w| w.next_sibling())
                    .and_then(|w| w.downcast::<gtk::Box>().ok());

                if let Some(m) = monogram {
                    m.set_text(&monogram_for_account(acc));
                }
                if let Some(tc) = text_col {
                    if let Some(title) = tc
                        .first_child()
                        .and_then(|w| w.downcast::<gtk::Label>().ok())
                    {
                        title.set_text(if acc.name.is_empty() {
                            "(Untitled)"
                        } else {
                            &acc.name
                        });
                        if let Some(sub) = title
                            .next_sibling()
                            .and_then(|w| w.downcast::<gtk::Label>().ok())
                        {
                            let subtitle_text = if !acc.username.is_empty() {
                                acc.username.clone()
                            } else if let Some(domain) = acc.display_domain() {
                                domain
                            } else {
                                acc.kind.label().to_string()
                            };
                            sub.set_text(&subtitle_text);
                        }
                    }
                }
                if let Some(b) = badges {
                    if let Some(totp_icon) = b.first_child() {
                        totp_icon.set_visible(acc.totp_secret.is_some());
                        if let Some(star_icon) = totp_icon.next_sibling() {
                            star_icon.set_visible(acc.favorite);
                        }
                    }
                }
            });
        }

        let list_view = gtk::ListView::new(Some(selection.clone()), Some(factory));
        list_view.add_css_class("navigation-sidebar");

        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&list_view)
            .build();
        root.append(&scrolled);

        let suppress_select = Rc::new(RefCell::new(false));

        // Selection signal
        {
            let suppress = suppress_select.clone();
            let on_sel = on_select.clone();
            selection.connect_selected_item_notify(move |sel| {
                if *suppress.borrow() {
                    return;
                }
                let id = sel
                    .selected_item()
                    .and_then(|o| o.downcast::<gtk::StringObject>().ok())
                    .map(|s| s.string().to_string());
                on_sel(id);
            });
        }

        // Search entry signal
        {
            let st = state.clone();
            let cb = on_filter_changed.clone();
            search_entry.connect_search_changed(move |entry| {
                {
                    let mut s = st.borrow_mut();
                    s.search_query = entry.text().to_string();
                    s.touch_activity();
                }
                cb();
            });
        }

        // Sort dropdown signal
        {
            let st = state.clone();
            let cb = on_filter_changed.clone();
            sort_dropdown.connect_selected_notify(move |dd| {
                let order = match dd.selected() {
                    1 => SortOrder::NameDesc,
                    2 => SortOrder::RecentlyModified,
                    _ => SortOrder::NameAsc,
                };
                {
                    let mut s = st.borrow_mut();
                    s.sort_order = order;
                    s.touch_activity();
                }
                cb();
            });
        }

        Self {
            root,
            search_entry,
            store,
            selection,
            count_label,
            state,
            suppress_select,
        }
    }

    /// Re-filter, sort, and repopulate the virtualized store from `AppState`.
    pub fn refresh(&self) {
        let (ids, selected_id) = {
            let s = self.state.borrow();
            let Some(active) = &s.active else {
                drop(s);
                self.store.remove_all();
                self.count_label.set_text("0 items");
                return;
            };

            let mut matching: Vec<&Account> = active
                .vault
                .accounts
                .iter()
                .filter(|acc| matches_sidebar_filter(acc, &s.sidebar_filter))
                .filter(|acc| acc.matches_query(&s.search_query))
                .collect();

            match s.sort_order {
                SortOrder::NameAsc => {
                    matching.sort_by(|a, b| {
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase())
                    });
                }
                SortOrder::NameDesc => {
                    matching.sort_by(|a, b| {
                        b.name
                            .to_ascii_lowercase()
                            .cmp(&a.name.to_ascii_lowercase())
                    });
                }
                SortOrder::RecentlyModified => {
                    matching.sort_by(|a, b| b.last_modified_gmt.cmp(&a.last_modified_gmt));
                }
            }

            let ids: Vec<String> = matching.into_iter().map(|a| a.id.clone()).collect();
            (ids, s.selected_account_id.clone())
        };

        *self.suppress_select.borrow_mut() = true;
        self.store.remove_all();
        let mut selected_pos = None;
        for (idx, id) in ids.iter().enumerate() {
            if selected_id.as_deref() == Some(id.as_str()) {
                selected_pos = Some(idx as u32);
            }
            self.store.append(&gtk::StringObject::new(id));
        }

        if let Some(pos) = selected_pos {
            self.selection.set_selected(pos);
        } else {
            self.selection.set_selected(gtk::INVALID_LIST_POSITION);
        }
        *self.suppress_select.borrow_mut() = false;

        let count = ids.len();
        self.count_label.set_text(&if count == 1 {
            "1 item".to_string()
        } else {
            format!("{count} items")
        });
    }
}

fn matches_sidebar_filter(acc: &Account, filter: &SidebarFilter) -> bool {
    match filter {
        SidebarFilter::All => true,
        SidebarFilter::Favorites => acc.favorite,
        SidebarFilter::Logins => acc.kind == ItemKind::Login,
        SidebarFilter::SecureNotes => acc.is_secure_note && acc.kind != ItemKind::PaymentCard,
        SidebarFilter::PaymentCards => acc.kind == ItemKind::PaymentCard,
        SidebarFilter::TotpOnly => acc.totp_secret.is_some(),
        SidebarFilter::Folder(f) => acc.share_id.is_none() && acc.group == *f,
        SidebarFilter::SharedFolder(sid) => acc.share_id.as_deref() == Some(sid.as_str()),
    }
}

pub fn monogram_for_account(acc: &Account) -> String {
    let source = if !acc.name.trim().is_empty() {
        acc.name.trim()
    } else {
        acc.username.trim()
    };
    let mut chars = source.chars().filter(|c| c.is_alphanumeric());
    match (chars.next(), chars.next()) {
        (Some(a), Some(b)) => format!("{}{}", a.to_uppercase(), b.to_uppercase()),
        (Some(a), None) => a.to_uppercase().to_string(),
        _ => "?".to_string(),
    }
}
