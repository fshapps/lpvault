use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, Align, Orientation};
use libadwaita as adw;
use libadwaita::prelude::*;

use lp_core::{LastPassClient, MfaChallenge, OobChallenge, VaultCache};

use crate::app_state::{runtime, AppState, BgEvent};

/// Login, Offline Unlock, and MFA (OTP + Out-of-Band Push) view controller.
#[derive(Clone)]
pub struct LoginView {
    pub root: gtk::Box,
    sub_stack: gtk::Stack,
    email_row: adw::EntryRow,
    password_row: adw::PasswordEntryRow,
    trust_row: adw::SwitchRow,
    sign_in_btn: gtk::Button,
    offline_btn: gtk::Button,
    status_label: gtk::Label,
    spinner: gtk::Spinner,

    // OTP page widgets
    otp_title: gtk::Label,
    otp_subtitle: gtk::Label,
    otp_entry: adw::EntryRow,
    otp_submit_btn: gtk::Button,

    // OOB Push page widgets
    oob_title: gtk::Label,
    oob_spinner: gtk::Spinner,
    oob_fallback_btn: gtk::Button,
}

impl LoginView {
    pub fn new(
        state: Rc<RefCell<AppState>>,
        bg_tx: async_channel::Sender<BgEvent>,
    ) -> Self {
        let root = gtk::Box::new(Orientation::Vertical, 0);

        let header = adw::HeaderBar::builder()
            .show_title(false)
            .build();
        root.append(&header);

        let sub_stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::SlideLeftRight)
            .vexpand(true)
            .build();

        // === Page 1: Credentials ===
        let cred_box = gtk::Box::new(Orientation::Vertical, 18);
        cred_box.set_valign(Align::Center);
        cred_box.set_margin_top(24);
        cred_box.set_margin_bottom(32);
        cred_box.set_margin_start(18);
        cred_box.set_margin_end(18);

        let logo = gtk::Image::builder()
            .icon_name("security-high-symbolic")
            .pixel_size(64)
            .build();
        let title = gtk::Label::builder()
            .label("LPVault")
            .build();
        title.add_css_class("title-1");
        let subtitle = gtk::Label::builder()
            .label(concat!(
                "Native Linux client for LastPass · v",
                env!("CARGO_PKG_VERSION")
            ))
            .build();
        subtitle.add_css_class("dim-label");

        let form_group = adw::PreferencesGroup::new();
        let email_row = adw::EntryRow::builder()
            .title("LastPass Email")
            .input_purpose(gtk::InputPurpose::Email)
            .build();
        if let Some(last) = &state.borrow().config.last_email {
            email_row.set_text(last);
        }

        let password_row = adw::PasswordEntryRow::builder()
            .title("Master Password")
            .build();

        let trust_row = adw::SwitchRow::builder()
            .title("Trust This Device")
            .subtitle("Skip MFA on subsequent logins for 30 days")
            .active(true)
            .build();

        form_group.add(&email_row);
        form_group.add(&password_row);
        form_group.add(&trust_row);

        let status_box = gtk::Box::new(Orientation::Horizontal, 8);
        status_box.set_halign(Align::Center);
        let spinner = gtk::Spinner::new();
        spinner.set_visible(false);
        let status_label = gtk::Label::new(None);
        status_label.set_wrap(true);
        status_label.add_css_class("error");
        status_box.append(&spinner);
        status_box.append(&status_label);

        let sign_in_btn = gtk::Button::with_label("Sign In to LastPass");
        sign_in_btn.add_css_class("suggested-action");
        sign_in_btn.add_css_class("pill");

        let offline_btn = gtk::Button::with_label("Unlock Offline Vault Cache");
        offline_btn.add_css_class("pill");
        let has_cache = VaultCache::open_default()
            .map(|c| c.exists())
            .unwrap_or(false);
        offline_btn.set_visible(has_cache);

        let demo_btn = gtk::Button::with_label("Launch Demo Vault (Offline Sandbox)");
        demo_btn.add_css_class("flat");

        cred_box.append(&logo);
        cred_box.append(&title);
        cred_box.append(&subtitle);
        cred_box.append(&form_group);
        cred_box.append(&status_box);
        cred_box.append(&sign_in_btn);
        cred_box.append(&offline_btn);
        cred_box.append(&demo_btn);

        let cred_clamp = adw::Clamp::builder()
            .maximum_size(420)
            .child(&cred_box)
            .build();
        sub_stack.add_named(&cred_clamp, Some("credentials"));

        // === Page 2: OTP MFA ===
        let otp_box = gtk::Box::new(Orientation::Vertical, 18);
        otp_box.set_valign(Align::Center);
        otp_box.set_margin_start(18);
        otp_box.set_margin_end(18);

        let otp_icon = gtk::Image::builder()
            .icon_name("dialog-password-symbolic")
            .pixel_size(48)
            .build();
        let otp_title = gtk::Label::new(Some("Two-Factor Verification"));
        otp_title.add_css_class("title-2");
        let otp_subtitle = gtk::Label::new(Some("Enter your verification code"));
        otp_subtitle.add_css_class("dim-label");
        otp_subtitle.set_wrap(true);

        let otp_group = adw::PreferencesGroup::new();
        let otp_entry = adw::EntryRow::builder()
            .title("One-Time Code / YubiKey OTP")
            .build();
        otp_group.add(&otp_entry);

        let otp_submit_btn = gtk::Button::with_label("Verify Code");
        otp_submit_btn.add_css_class("suggested-action");
        otp_submit_btn.add_css_class("pill");

        let otp_cancel_btn = gtk::Button::with_label("Back to Sign In");
        otp_cancel_btn.add_css_class("pill");

        otp_box.append(&otp_icon);
        otp_box.append(&otp_title);
        otp_box.append(&otp_subtitle);
        otp_box.append(&otp_group);
        otp_box.append(&otp_submit_btn);
        otp_box.append(&otp_cancel_btn);

        let otp_clamp = adw::Clamp::builder()
            .maximum_size(420)
            .child(&otp_box)
            .build();
        sub_stack.add_named(&otp_clamp, Some("otp"));

        // === Page 3: Out-of-Band Push MFA ===
        let oob_box = gtk::Box::new(Orientation::Vertical, 18);
        oob_box.set_valign(Align::Center);
        oob_box.set_margin_start(18);
        oob_box.set_margin_end(18);

        let oob_spinner = gtk::Spinner::new();
        oob_spinner.set_size_request(48, 48);
        let oob_title = gtk::Label::new(Some("Approve Sign-In Request"));
        oob_title.add_css_class("title-2");
        let oob_desc = gtk::Label::new(Some(
            "Check your mobile authenticator app to approve this login.",
        ));
        oob_desc.add_css_class("dim-label");
        oob_desc.set_wrap(true);

        let oob_fallback_btn = gtk::Button::with_label("Enter Passcode Instead");
        oob_fallback_btn.add_css_class("pill");
        let oob_cancel_btn = gtk::Button::with_label("Cancel");
        oob_cancel_btn.add_css_class("pill");

        oob_box.append(&oob_spinner);
        oob_box.append(&oob_title);
        oob_box.append(&oob_desc);
        oob_box.append(&oob_fallback_btn);
        oob_box.append(&oob_cancel_btn);

        let oob_clamp = adw::Clamp::builder()
            .maximum_size(420)
            .child(&oob_box)
            .build();
        sub_stack.add_named(&oob_clamp, Some("oob"));

        root.append(&sub_stack);

        let view = Self {
            root,
            sub_stack,
            email_row,
            password_row,
            trust_row,
            sign_in_btn,
            offline_btn,
            status_label,
            spinner,
            otp_title,
            otp_subtitle,
            otp_entry,
            otp_submit_btn,
            oob_title,
            oob_spinner,
            oob_fallback_btn,
        };

        // Wire Sign In button & Enter key in password entry
        {
            let v = view.clone();
            let st = state.clone();
            let tx = bg_tx.clone();
            let trigger_login = Rc::new(move || {
                let email = v.email_row.text().trim().to_string();
                let password = v.password_row.text().to_string();
                let trust = v.trust_row.is_active();
                if email.is_empty() || password.is_empty() {
                    v.show_error("Please enter both your email and master password.");
                    return;
                }
                v.set_busy(true, "Deriving key and authenticating...");

                let trusted_id = {
                    let mut s = st.borrow_mut();
                    s.config.last_email = Some(email.clone());
                    if trust && s.config.trusted_device_id.is_none() {
                        s.config.trusted_device_id = Some(VaultCache::generate_trusted_id());
                    }
                    let _ = s.config.save_default();
                    s.pending_trust = trust;
                    s.config.trusted_device_id.clone()
                };

                let client = match LastPassClient::new() {
                    Ok(c) => c,
                    Err(e) => {
                        v.show_error(&format!("TLS client error: {e}"));
                        return;
                    }
                };
                st.borrow_mut().pending_client = Some(client.clone());

                let tx = tx.clone();
                runtime().spawn(async move {
                    let res = client
                        .login(&email, &password, trusted_id.as_deref())
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(BgEvent::LoginResult(res, trust)).await;
                });
            });

            let t1 = trigger_login.clone();
            view.sign_in_btn.connect_clicked(move |_| t1());
            let t2 = trigger_login.clone();
            view.password_row.connect_entry_activated(move |_| t2());
        }

        // Wire Offline Cache unlock
        {
            let v = view.clone();
            let tx = bg_tx.clone();
            view.offline_btn.connect_clicked(move |_| {
                let password = v.password_row.text().to_string();
                if password.is_empty() {
                    v.show_error("Enter your master password to decrypt the offline cache.");
                    return;
                }
                v.set_busy(true, "Decrypting offline vault cache...");
                let tx = tx.clone();
                runtime().spawn(async move {
                    let ev = tokio::task::spawn_blocking(move || {
                        AppState::unlock_offline_cache(password)
                    })
                    .await
                    .unwrap_or_else(|e| BgEvent::Error(format!("Worker error: {e}")));
                    let _ = tx.send(ev).await;
                });
            });
        }

        // Wire Demo Vault button
        {
            let v = view.clone();
            let tx = bg_tx.clone();
            demo_btn.connect_clicked(move |_| {
                v.set_busy(true, "Generating encrypted demo vault...");
                let tx = tx.clone();
                runtime().spawn(async move {
                    let ev = tokio::task::spawn_blocking(AppState::build_demo_session)
                        .await
                        .unwrap_or_else(|e| BgEvent::Error(format!("Demo worker error: {e}")));
                    let _ = tx.send(ev).await;
                });
            });
        }

        // Wire OTP Submit & Cancel
        {
            let v = view.clone();
            let st = state.clone();
            let tx = bg_tx.clone();
            let submit_otp = Rc::new(move || {
                let code = v.otp_entry.text().trim().to_string();
                if code.is_empty() {
                    return;
                }
                let (client_opt, challenge_opt, trust) = {
                    let s = st.borrow();
                    (
                        s.pending_client.clone(),
                        s.pending_otp.clone(),
                        s.pending_trust,
                    )
                };
                let (Some(client), Some(challenge)) = (client_opt, challenge_opt) else {
                    v.reset_to_credentials();
                    return;
                };
                v.otp_submit_btn.set_sensitive(false);
                let tx = tx.clone();
                runtime().spawn(async move {
                    let res = client
                        .submit_otp(&challenge, &code, trust)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(BgEvent::LoginResult(res, trust)).await;
                });
            });

            let s1 = submit_otp.clone();
            view.otp_submit_btn.connect_clicked(move |_| s1());
            let s2 = submit_otp.clone();
            view.otp_entry.connect_entry_activated(move |_| s2());
        }

        {
            let v = view.clone();
            let st = state.clone();
            otp_cancel_btn.connect_clicked(move |_| {
                st.borrow_mut().pending_otp = None;
                v.reset_to_credentials();
            });
        }

        // Wire OOB Cancel & OTP Fallback
        {
            let v = view.clone();
            let st = state.clone();
            oob_cancel_btn.connect_clicked(move |_| {
                st.borrow_mut().pending_oob = None;
                v.reset_to_credentials();
            });
        }
        {
            let v = view.clone();
            let st = state.clone();
            view.oob_fallback_btn.connect_clicked(move |_| {
                let oob = st.borrow_mut().pending_oob.take();
                if let Some(oob) = oob {
                    let challenge = MfaChallenge {
                        kind: lp_core::MfaKind::OutOfBandPasscode(format!(
                            "{} OTP",
                            oob.provider_name
                        )),
                        message: format!("Enter passcode from {}", oob.provider_name),
                        is_retry_error: false,
                        server: oob.server,
                        username: oob.username,
                        iterations: oob.iterations,
                        trusted_id: oob.trusted_id,
                        login_key: oob.login_key,
                        decryption_key: oob.decryption_key,
                    };
                    st.borrow_mut().pending_otp = Some(challenge.clone());
                    v.show_otp_challenge(&challenge);
                }
            });
        }

        view
    }

    pub fn set_busy(&self, busy: bool, msg: &str) {
        self.sign_in_btn.set_sensitive(!busy);
        self.offline_btn.set_sensitive(!busy);
        self.email_row.set_sensitive(!busy);
        self.password_row.set_sensitive(!busy);
        self.spinner.set_visible(busy);
        if busy {
            self.spinner.start();
            self.status_label.remove_css_class("error");
            self.status_label.add_css_class("dim-label");
        } else {
            self.spinner.stop();
        }
        self.status_label.set_text(msg);
    }

    pub fn show_error(&self, message: &str) {
        self.set_busy(false, "");
        self.otp_submit_btn.set_sensitive(true);
        self.oob_spinner.stop();
        self.sub_stack.set_visible_child_name("credentials");
        self.status_label.remove_css_class("dim-label");
        self.status_label.add_css_class("error");
        self.status_label.set_text(message);
    }

    pub fn show_otp_challenge(&self, challenge: &MfaChallenge) {
        self.set_busy(false, "");
        self.otp_title
            .set_text(&format!("{} Required", challenge.kind.display_name()));
        self.otp_subtitle.set_text(&challenge.message);
        if challenge.is_retry_error {
            self.otp_subtitle.remove_css_class("dim-label");
            self.otp_subtitle.add_css_class("error");
        } else {
            self.otp_subtitle.remove_css_class("error");
            self.otp_subtitle.add_css_class("dim-label");
        }
        self.otp_entry.set_text("");
        self.otp_submit_btn.set_sensitive(true);
        self.sub_stack.set_visible_child_name("otp");
        self.otp_entry.grab_focus();
    }

    pub fn show_oob_challenge(&self, challenge: &OobChallenge) {
        self.set_busy(false, "");
        self.oob_title
            .set_text(&format!("Waiting for {}", challenge.provider_name));
        self.oob_fallback_btn
            .set_visible(challenge.can_fallback_to_otp);
        self.oob_spinner.start();
        self.sub_stack.set_visible_child_name("oob");
    }

    pub fn reset_to_credentials(&self) {
        self.password_row.set_text("");
        self.otp_entry.set_text("");
        self.set_busy(false, "");
        self.oob_spinner.stop();
        let has_cache = VaultCache::open_default()
            .map(|c| c.exists())
            .unwrap_or(false);
        self.offline_btn.set_visible(has_cache);
        self.sub_stack.set_visible_child_name("credentials");
    }
}
