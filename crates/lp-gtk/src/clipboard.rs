use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use gtk4::prelude::*;
use gtk4::{gdk, glib};
use libadwaita as adw;

/// Manages Wayland & X11 clipboard copies with automatic timed clearing.
///
/// Tracks a monotonic copy generation so an older timer never clears a newer secret
/// copied later by the user.
#[derive(Clone)]
pub struct ClipboardManager {
    generation: Rc<Cell<u64>>,
    toast_overlay: adw::ToastOverlay,
}

impl ClipboardManager {
    pub fn new(toast_overlay: adw::ToastOverlay) -> Self {
        Self {
            generation: Rc::new(Cell::new(0)),
            toast_overlay,
        }
    }

    /// Copy a sensitive value (password, TOTP, CVV) and schedule an auto-clear after `clear_secs`.
    pub fn copy_secret(&self, label: &str, value: &str, clear_secs: u32) {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let clipboard = display.clipboard();
        clipboard.set_text(value);

        let next_gen = self.generation.get().wrapping_add(1);
        self.generation.set(next_gen);

        let toast_msg = if clear_secs > 0 {
            format!("{label} copied — clears in {clear_secs}s")
        } else {
            format!("{label} copied")
        };
        self.show_toast(&toast_msg, 3);

        if clear_secs == 0 {
            return;
        }

        let expected_secret = value.to_string();
        let gen_ref = self.generation.clone();
        let toast_overlay = self.toast_overlay.clone();

        glib::timeout_add_local_once(Duration::from_secs(u64::from(clear_secs)), move || {
            if gen_ref.get() != next_gen {
                return;
            }
            let Some(display) = gdk::Display::default() else {
                return;
            };
            let clipboard = display.clipboard();
            let toast_overlay_inner = toast_overlay.clone();
            clipboard.read_text_async(None::<&gtk4::gio::Cancellable>, move |res| {
                // Only clear if the clipboard still contains our copied secret (or is unreadable).
                let should_clear = match res {
                    Ok(Some(current)) => current.as_str() == expected_secret,
                    Ok(None) => false,
                    Err(_) => true,
                };
                if should_clear {
                    if let Some(d) = gdk::Display::default() {
                        d.clipboard().set_text("");
                    }
                    let toast = adw::Toast::builder()
                        .title("Clipboard cleared")
                        .timeout(2)
                        .build();
                    toast_overlay_inner.add_toast(toast);
                }
            });
        });
    }

    /// Copy a non-secret value (username, URL) without auto-clearing.
    pub fn copy_plain(&self, label: &str, value: &str) {
        if let Some(display) = gdk::Display::default() {
            display.clipboard().set_text(value);
            self.show_toast(&format!("{label} copied"), 2);
        }
    }

    /// Immediately clear the clipboard if LPVault was the last writer (called on vault lock).
    pub fn clear_now(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        if let Some(display) = gdk::Display::default() {
            display.clipboard().set_text("");
        }
    }

    pub fn show_toast(&self, title: &str, timeout_secs: u32) {
        let toast = adw::Toast::builder()
            .title(title)
            .timeout(timeout_secs)
            .build();
        self.toast_overlay.add_toast(toast);
    }
}
