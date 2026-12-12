use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::{
    estimate_entropy_bits, generate_passphrase, generate_password, PassphraseOptions,
    PasswordOptions, PasswordStrength,
};

use crate::clipboard::ClipboardManager;

/// Present an interactive Password & Passphrase Generator dialog.
///
/// If `on_apply` is provided (when opened from the Item Editor), a "Use Password" button
/// populates the caller's password field and closes the dialog.
pub fn show_password_generator(
    parent: &impl IsA<gtk::Widget>,
    clipboard: ClipboardManager,
    clear_secs: u32,
    on_apply: Option<Rc<dyn Fn(String)>>,
) {
    let dialog = adw::Dialog::builder()
        .title("Password Generator")
        .content_width(460)
        .content_height(560)
        .build();

    let toolbar_view = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    toolbar_view.add_top_bar(&header);

    let root = gtk::Box::new(Orientation::Vertical, 16);
    root.set_margin_top(16);
    root.set_margin_bottom(20);
    root.set_margin_start(18);
    root.set_margin_end(18);

    // Output preview card
    let preview_box = gtk::Box::new(Orientation::Vertical, 8);
    preview_box.add_css_class("card");
    preview_box.set_margin_bottom(4);

    let preview_inner = gtk::Box::new(Orientation::Vertical, 8);
    preview_inner.set_margin_top(14);
    preview_inner.set_margin_bottom(14);
    preview_inner.set_margin_start(14);
    preview_inner.set_margin_end(14);

    let output_label = gtk::Label::new(None);
    output_label.set_selectable(true);
    output_label.set_wrap(true);
    output_label.set_wrap_mode(gtk::pango::WrapMode::Char);
    output_label.add_css_class("lp-mono");
    output_label.add_css_class("title-3");
    output_label.set_xalign(0.0);

    let strength_bar = gtk::ProgressBar::new();
    let strength_label = gtk::Label::new(None);
    strength_label.set_xalign(0.0);
    strength_label.add_css_class("caption");

    let btn_row = gtk::Box::new(Orientation::Horizontal, 8);
    let regen_btn = gtk::Button::with_label("Regenerate");
    regen_btn.set_icon_name("view-refresh-symbolic");
    let copy_btn = gtk::Button::with_label("Copy");
    copy_btn.add_css_class("suggested-action");

    btn_row.append(&regen_btn);
    btn_row.append(&copy_btn);

    let apply_btn = if on_apply.is_some() {
        let b = gtk::Button::with_label("Use Password");
        b.add_css_class("suggested-action");
        copy_btn.remove_css_class("suggested-action");
        btn_row.append(&b);
        Some(b)
    } else {
        None
    };

    preview_inner.append(&output_label);
    preview_inner.append(&strength_bar);
    preview_inner.append(&strength_label);
    preview_inner.append(&btn_row);
    preview_box.append(&preview_inner);
    root.append(&preview_box);

    // Mode switcher (Random Password vs Passphrase)
    let view_stack = adw::ViewStack::new();
    let switcher = adw::ViewSwitcher::builder()
        .stack(&view_stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    root.append(&switcher);

    // --- Random Password Page ---
    let pw_group = adw::PreferencesGroup::new();
    let length_row = adw::SpinRow::with_range(8.0, 128.0, 1.0);
    length_row.set_title("Length");
    length_row.set_value(20.0);
    pw_group.add(&length_row);

    let upper_row = adw::SwitchRow::builder()
        .title("Uppercase Letters (A–Z)")
        .active(true)
        .build();
    let lower_row = adw::SwitchRow::builder()
        .title("Lowercase Letters (a–z)")
        .active(true)
        .build();
    let digits_row = adw::SwitchRow::builder()
        .title("Numbers (0–9)")
        .active(true)
        .build();
    let symbols_row = adw::SwitchRow::builder()
        .title("Symbols (!@#$...)")
        .active(true)
        .build();
    let no_ambig_row = adw::SwitchRow::builder()
        .title("Avoid Ambiguous Characters")
        .subtitle("Excludes 0, O, 1, l, I")
        .active(false)
        .build();

    pw_group.add(&upper_row);
    pw_group.add(&lower_row);
    pw_group.add(&digits_row);
    pw_group.add(&symbols_row);
    pw_group.add(&no_ambig_row);

    view_stack.add_titled_with_icon(
        &pw_group,
        Some("password"),
        "Password",
        "dialog-password-symbolic",
    );

    // --- Passphrase Page ---
    let phrase_group = adw::PreferencesGroup::new();
    let words_row = adw::SpinRow::with_range(3.0, 10.0, 1.0);
    words_row.set_title("Word Count");
    words_row.set_value(5.0);
    phrase_group.add(&words_row);

    let sep_row = adw::EntryRow::builder()
        .title("Separator")
        .text("-")
        .build();
    let cap_row = adw::SwitchRow::builder()
        .title("Capitalize Words")
        .active(true)
        .build();
    let num_row = adw::SwitchRow::builder()
        .title("Include Number")
        .active(true)
        .build();

    phrase_group.add(&sep_row);
    phrase_group.add(&cap_row);
    phrase_group.add(&num_row);

    view_stack.add_titled_with_icon(
        &phrase_group,
        Some("passphrase"),
        "Passphrase",
        "format-text-rich-symbolic",
    );

    root.append(&view_stack);

    let scrolled = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&root)
        .build();
    toolbar_view.set_content(Some(&scrolled));
    dialog.set_child(Some(&toolbar_view));

    let current_secret = Rc::new(RefCell::new(String::new()));

    let refresh: Rc<dyn Fn()> = {
        let view_stack = view_stack.clone();
        let length_row = length_row.clone();
        let upper_row = upper_row.clone();
        let lower_row = lower_row.clone();
        let digits_row = digits_row.clone();
        let symbols_row = symbols_row.clone();
        let no_ambig_row = no_ambig_row.clone();
        let words_row = words_row.clone();
        let sep_row = sep_row.clone();
        let cap_row = cap_row.clone();
        let num_row = num_row.clone();
        let output_label = output_label.clone();
        let strength_bar = strength_bar.clone();
        let strength_label = strength_label.clone();
        let current_secret = current_secret.clone();

        Rc::new(move || {
            let mode = view_stack
                .visible_child_name()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "password".into());

            let generated = if mode == "passphrase" {
                let opts = PassphraseOptions {
                    words: words_row.value() as usize,
                    separator: sep_row.text().to_string(),
                    capitalize: cap_row.is_active(),
                    include_number: num_row.is_active(),
                };
                generate_passphrase(&opts)
            } else {
                let opts = PasswordOptions {
                    length: length_row.value() as usize,
                    lowercase: lower_row.is_active(),
                    uppercase: upper_row.is_active(),
                    digits: digits_row.is_active(),
                    symbols: symbols_row.is_active(),
                    exclude_ambiguous: no_ambig_row.is_active(),
                };
                generate_password(&opts)
            };

            match generated {
                Ok(secret) => {
                    let s = secret.expose().to_string();
                    let bits = estimate_entropy_bits(&s);
                    let strength = PasswordStrength::from_entropy(bits);
                    output_label.set_text(&s);
                    strength_bar.set_fraction(strength.fraction());
                    strength_label.set_text(&format!(
                        "Strength: {} (~{:.0} bits)",
                        strength.label(),
                        bits
                    ));
                    for cls in [
                        "lp-strength-weak",
                        "lp-strength-fair",
                        "lp-strength-good",
                        "lp-strength-strong",
                    ] {
                        strength_label.remove_css_class(cls);
                    }
                    let cls = match strength {
                        PasswordStrength::Weak => "lp-strength-weak",
                        PasswordStrength::Fair => "lp-strength-fair",
                        PasswordStrength::Good => "lp-strength-good",
                        PasswordStrength::Strong | PasswordStrength::Excellent => {
                            "lp-strength-strong"
                        }
                    };
                    strength_label.add_css_class(cls);
                    *current_secret.borrow_mut() = s;
                }
                Err(e) => {
                    output_label.set_text(&format!("Error: {e}"));
                }
            }
        })
    };

    refresh();

    // Wire signals to regenerate dynamically
    {
        let r = refresh.clone();
        regen_btn.connect_clicked(move |_| r());
    }
    {
        let r = refresh.clone();
        view_stack.connect_visible_child_name_notify(move |_| r());
    }
    {
        let r = refresh.clone();
        length_row.connect_value_notify(move |_| r());
    }
    for sw in [&upper_row, &lower_row, &digits_row, &symbols_row, &no_ambig_row, &cap_row, &num_row]
    {
        let r = refresh.clone();
        sw.connect_active_notify(move |_| r());
    }
    {
        let r = refresh.clone();
        words_row.connect_value_notify(move |_| r());
    }
    {
        let r = refresh.clone();
        sep_row.connect_changed(move |_| r());
    }

    {
        let current_secret = current_secret.clone();
        let clipboard = clipboard.clone();
        copy_btn.connect_clicked(move |_| {
            let s = current_secret.borrow().clone();
            if !s.is_empty() {
                clipboard.copy_secret("Generated password", &s, clear_secs);
            }
        });
    }

    if let (Some(btn), Some(cb)) = (apply_btn, on_apply) {
        let current_secret = current_secret.clone();
        let dialog_weak = dialog.downgrade();
        btn.connect_clicked(move |_| {
            let s = current_secret.borrow().clone();
            if !s.is_empty() {
                cb(s);
            }
            if let Some(d) = dialog_weak.upgrade() {
                d.close();
            }
        });
    }

    dialog.present(Some(parent));
}
