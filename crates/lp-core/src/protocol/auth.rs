use std::collections::HashMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::crypto::{
    cipher::PrivateKey,
    kdf::{DecryptionKey, LoginKey},
};
use crate::error::{LpError, Result};
use crate::protocol::{
    client::LastPassClient,
    xml::{parse_xml_response, LastPassXmlResponse},
};

const DEFAULT_FALLBACK_ITERATIONS: u32 = 600_000;
const MAX_REDIRECT_HOPS: usize = 3;

/// Active authenticated LastPass session.
#[derive(Clone)]
pub struct Session {
    pub uid: String,
    pub session_id: Zeroizing<String>,
    pub token: Zeroizing<String>,
    pub server: Option<String>,
    pub accts_version: u64,
    pub iterations: u32,
    pub username: String,
    pub private_key: Option<PrivateKey>,
    pub private_key_enc: Option<String>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("uid", &self.uid)
            .field("session_id", &"[REDACTED]")
            .field("token", &"[REDACTED]")
            .field("server", &self.server)
            .field("accts_version", &self.accts_version)
            .field("iterations", &self.iterations)
            .field("username", &self.username)
            .field("has_private_key", &self.private_key.is_some())
            .finish()
    }
}

/// MFA mechanism requested by LastPass `login.php`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MfaKind {
    GoogleAuthenticator,
    MicrosoftAuthenticator,
    Yubikey,
    Duo,
    Sesame,
    OutOfBandPasscode(String),
    GenericOtp(String),
}

impl MfaKind {
    pub fn display_name(&self) -> &str {
        match self {
            Self::GoogleAuthenticator => "Google Authenticator",
            Self::MicrosoftAuthenticator => "Microsoft Authenticator",
            Self::Yubikey => "YubiKey OTP",
            Self::Duo => "Duo Security",
            Self::Sesame => "LastPass Sesame",
            Self::OutOfBandPasscode(name) => name.as_str(),
            Self::GenericOtp(name) => name.as_str(),
        }
    }

    pub fn post_param(&self) -> &'static str {
        match self {
            Self::Sesame => "sesameotp",
            _ => "otp",
        }
    }

    pub fn is_oob_passcode(&self) -> bool {
        matches!(self, Self::OutOfBandPasscode(_))
    }
}

/// State returned when LastPass requires a one-time passcode (OTP / YubiKey).
#[derive(Clone, Debug)]
pub struct MfaChallenge {
    pub kind: MfaKind,
    pub message: String,
    pub is_retry_error: bool,
    pub server: Option<String>,
    pub username: String,
    pub iterations: u32,
    pub trusted_id: Option<String>,
    pub login_key: LoginKey,
    pub decryption_key: DecryptionKey,
}

/// State returned when LastPass initiates an Out-of-Band push approval (e.g. LastPass Authenticator / Duo Push).
#[derive(Clone, Debug)]
pub struct OobChallenge {
    pub provider_name: String,
    pub retry_id: Option<String>,
    pub can_fallback_to_otp: bool,
    pub server: Option<String>,
    pub username: String,
    pub iterations: u32,
    pub trusted_id: Option<String>,
    pub login_key: LoginKey,
    pub decryption_key: DecryptionKey,
}

/// Outcome of a `login()` or MFA continuation step.
#[derive(Debug)]
pub enum LoginOutcome {
    Authenticated {
        session: Box<Session>,
        decryption_key: DecryptionKey,
    },
    MfaOtpRequired(MfaChallenge),
    MfaOutOfBandPending(OobChallenge),
}

impl LastPassClient {
    /// Query `iterations.php` for the user's configured PBKDF2 round count.
    pub async fn fetch_iterations(&self, username: &str) -> Result<u32> {
        let user_lower = username.trim().to_lowercase();
        let url = self.endpoint_url(None, "iterations.php")?;
        let resp = self
            .http()
            .post(url)
            .form(&[("email", user_lower.as_str())])
            .send()
            .await?
            .error_for_status()?;
        let body = resp.text().await?;
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Ok(DEFAULT_FALLBACK_ITERATIONS);
        }
        trimmed
            .parse::<u32>()
            .map_err(|_| LpError::Auth(format!("unexpected iterations.php response: '{trimmed}'")))
    }

    /// Perform initial login (fetches iterations, derives KDF keys, submits to `login.php`).
    ///
    /// Automatically handles LastPass regional server redirections (`lastpass.eu`, etc.)
    /// and `invalid_iterations` retries.
    pub async fn login(
        &self,
        username: &str,
        password: &str,
        trusted_id: Option<&str>,
    ) -> Result<LoginOutcome> {
        let user_lower = username.trim().to_lowercase();
        let mut iterations = self.fetch_iterations(&user_lower).await?;
        let mut server: Option<String> = None;

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let (decryption_key, login_key) =
                LoginKey::derive_pair(&user_lower, password, iterations)?;
            let mut params = base_login_params(
                &user_lower,
                login_key.as_hex(),
                iterations,
                trusted_id,
            );
            params.push(("outofbandsupported".to_string(), "1".to_string()));

            let url = self.endpoint_url(server.as_deref(), "login.php")?;
            let body = self
                .http()
                .post(url)
                .form(&params)
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;

            match parse_xml_response(&body)? {
                LastPassXmlResponse::Ok(attrs) => {
                    let session =
                        session_from_xml(&attrs, &user_lower, iterations, server, &decryption_key)?;
                    return Ok(LoginOutcome::Authenticated {
                        session: Box::new(session),
                        decryption_key,
                    });
                }
                LastPassXmlResponse::Error(attrs) => {
                    let cause = attrs.get("cause").map(String::as_str).unwrap_or("");
                    if cause == "redirection" || attrs.contains_key("server") {
                        if let Some(new_server) = attrs.get("server").filter(|s| !s.is_empty()) {
                            let _ = self.endpoint_url(Some(new_server), "login.php")?;
                            server = Some(new_server.clone());
                            continue;
                        }
                    }
                    if cause == "invalid_iterations" {
                        if let Some(new_iter) = attrs
                            .get("iterations")
                            .and_then(|s| s.parse::<u32>().ok())
                        {
                            if new_iter != iterations {
                                iterations = new_iter;
                                continue;
                            }
                        }
                    }
                    return interpret_login_error(
                        &attrs,
                        server,
                        user_lower,
                        iterations,
                        trusted_id.map(str::to_string),
                        login_key,
                        decryption_key,
                        None,
                    );
                }
            }
        }

        Err(LpError::Auth(
            "exceeded maximum LastPass login redirect/retry hops".into(),
        ))
    }

    /// Submit a one-time passcode (TOTP, YubiKey OTP, Duo/LastPass Authenticator passcode, etc.).
    pub async fn submit_otp(
        &self,
        challenge: &MfaChallenge,
        otp_code: &str,
        trust_device: bool,
    ) -> Result<LoginOutcome> {
        let trimmed_otp = otp_code.trim();

        // First attempt matches `lastpass-cli/endpoints-login.c` (with outofbandsupported=1 and
        // outofbandrequest=0 for OOB passcode fallback). If LastPass returns
        // `multifactorresponsefailed` for an OOB passcode, retry once without `outofband*` params
        // as some LastPass accounts only accept plain TOTP when OOB flags are omitted.
        let attempts: &[bool] = if challenge.kind.is_oob_passcode() {
            &[true, false]
        } else {
            &[false]
        };

        let mut last_error_attrs: Option<HashMap<String, String>> = None;

        for &with_oob_flags in attempts {
            let mut params = base_login_params(
                &challenge.username,
                challenge.login_key.as_hex(),
                challenge.iterations,
                challenge.trusted_id.as_deref(),
            );
            if with_oob_flags {
                params.push(("outofbandsupported".to_string(), "1".to_string()));
                params.push(("outofbandrequest".to_string(), "0".to_string()));
                params.push(("outofbandretry".to_string(), "0".to_string()));
                params.push(("outofbandretryid".to_string(), String::new()));
            }
            params.push((
                challenge.kind.post_param().to_string(),
                trimmed_otp.to_string(),
            ));
            if trust_device {
                params.push(("trustlabel".to_string(), default_trust_label()));
            }

            let url = self.endpoint_url(challenge.server.as_deref(), "login.php")?;
            let body = self
                .http()
                .post(url)
                .form(&params)
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;

            match parse_xml_response(&body)? {
                LastPassXmlResponse::Ok(attrs) => {
                    let session = session_from_xml(
                        &attrs,
                        &challenge.username,
                        challenge.iterations,
                        challenge.server.clone(),
                        &challenge.decryption_key,
                    )?;
                    return Ok(LoginOutcome::Authenticated {
                        session: Box::new(session),
                        decryption_key: challenge.decryption_key.clone(),
                    });
                }
                LastPassXmlResponse::Error(attrs) => {
                    let retry_without_oob = with_oob_flags
                        && attrs.get("cause").map(String::as_str)
                            == Some("multifactorresponsefailed");
                    last_error_attrs = Some(attrs);
                    if retry_without_oob {
                        continue;
                    }
                    break;
                }
            }
        }

        let attrs = last_error_attrs.unwrap_or_default();
        interpret_login_error(
            &attrs,
            challenge.server.clone(),
            challenge.username.clone(),
            challenge.iterations,
            challenge.trusted_id.clone(),
            challenge.login_key.clone(),
            challenge.decryption_key.clone(),
            Some(&challenge.kind),
        )
    }

    /// Poll `login.php` once for an Out-of-Band push approval (LastPass Authenticator / Duo Push).
    ///
    /// Matches `lastpass-cli/endpoints-login.c`:
    /// - Initial poll sends `outofbandrequest=1` (plus `trustlabel` if trusting device).
    /// - Subsequent retries send `outofbandrequest=1`, `outofbandretry=1`, `outofbandretryid=<id>`.
    /// - If LastPass immediately fails push MFA with `multifactorresponsefailed` (as seen in
    ///   `lastpass-cli#719`), automatically transitions to the 6-digit OTP passcode prompt.
    pub async fn poll_oob(
        &self,
        challenge: &OobChallenge,
        is_retry: bool,
        trust_device: bool,
    ) -> Result<LoginOutcome> {
        let mut params = base_login_params(
            &challenge.username,
            challenge.login_key.as_hex(),
            challenge.iterations,
            challenge.trusted_id.as_deref(),
        );
        params.push(("outofbandsupported".to_string(), "1".to_string()));
        params.push(("outofbandrequest".to_string(), "1".to_string()));
        if trust_device {
            params.push(("trustlabel".to_string(), default_trust_label()));
        }
        if is_retry {
            params.push(("outofbandretry".to_string(), "1".to_string()));
            if let Some(retry_id) = &challenge.retry_id {
                params.push(("outofbandretryid".to_string(), retry_id.clone()));
            }
        }

        let url = self.endpoint_url(challenge.server.as_deref(), "login.php")?;
        let body = self
            .http()
            .post(url)
            .form(&params)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        match parse_xml_response(&body)? {
            LastPassXmlResponse::Ok(attrs) => {
                let session = session_from_xml(
                    &attrs,
                    &challenge.username,
                    challenge.iterations,
                    challenge.server.clone(),
                    &challenge.decryption_key,
                )?;
                Ok(LoginOutcome::Authenticated {
                    session: Box::new(session),
                    decryption_key: challenge.decryption_key.clone(),
                })
            }
            LastPassXmlResponse::Error(attrs) => {
                let cause = attrs.get("cause").map(String::as_str).unwrap_or("");
                if cause == "outofbandrequired" {
                    let mut next = challenge.clone();
                    if let Some(rid) = attrs.get("retryid").filter(|s| !s.is_empty()) {
                        next.retry_id = Some(rid.clone());
                    }
                    return Ok(LoginOutcome::MfaOutOfBandPending(next));
                }
                if cause == "multifactorresponsefailed" {
                    tracing::warn!(
                        provider = %challenge.provider_name,
                        "Out-of-band push returned multifactorresponsefailed; falling back to OTP passcode prompt"
                    );
                    return Ok(LoginOutcome::MfaOtpRequired(MfaChallenge {
                        kind: MfaKind::OutOfBandPasscode(format!(
                            "{} Passcode",
                            challenge.provider_name
                        )),
                        message: format!(
                            "Push notification was not available for {}. Enter the 6-digit code from your authenticator app instead.",
                            challenge.provider_name
                        ),
                        is_retry_error: false,
                        server: challenge.server.clone(),
                        username: challenge.username.clone(),
                        iterations: challenge.iterations,
                        trusted_id: challenge.trusted_id.clone(),
                        login_key: challenge.login_key.clone(),
                        decryption_key: challenge.decryption_key.clone(),
                    }));
                }
                interpret_login_error(
                    &attrs,
                    challenge.server.clone(),
                    challenge.username.clone(),
                    challenge.iterations,
                    challenge.trusted_id.clone(),
                    challenge.login_key.clone(),
                    challenge.decryption_key.clone(),
                    None,
                )
            }
        }
    }

    /// Register a trusted device UUID via `trust.php` so subsequent logins skip MFA.
    pub async fn trust_device(
        &self,
        session: &Session,
        trusted_id: &str,
        label: Option<&str>,
    ) -> Result<()> {
        let label = label
            .map(str::to_string)
            .unwrap_or_else(default_trust_label);
        let url = self.endpoint_url(session.server.as_deref(), "trust.php")?;
        self.http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&[
                ("uuid", trusted_id),
                ("trustlabel", label.as_str()),
                ("token", session.token.as_str()),
            ])
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Check whether the current session is still accepted by `login_check.php`.
    pub async fn check_session(&self, session: &Session) -> Result<bool> {
        let url = self.endpoint_url(session.server.as_deref(), "login_check.php")?;
        let body = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&[("method", "cli")])
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        Ok(matches!(
            parse_xml_response(&body),
            Ok(LastPassXmlResponse::Ok(_))
        ))
    }

    /// Invalidate the active session on LastPass servers via `logout.php`.
    pub async fn logout(&self, session: &Session) -> Result<()> {
        let url = self.endpoint_url(session.server.as_deref(), "logout.php")?;
        let _ = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&[
                ("method", "cli"),
                ("noredirect", "1"),
                ("token", session.token.as_str()),
            ])
            .send()
            .await?;
        Ok(())
    }
}

fn base_login_params(
    username: &str,
    login_key_hex: &str,
    iterations: u32,
    trusted_id: Option<&str>,
) -> Vec<(String, String)> {
    let mut params = vec![
        ("xml".into(), "2".into()),
        ("username".into(), username.into()),
        ("hash".into(), login_key_hex.into()),
        ("iterations".into(), iterations.to_string()),
        ("includeprivatekeyenc".into(), "1".into()),
        ("method".into(), "cli".into()),
    ];
    if let Some(uuid) = trusted_id.filter(|s| !s.is_empty()) {
        params.push(("uuid".into(), uuid.into()));
    }
    params
}

fn session_from_xml(
    attrs: &HashMap<String, String>,
    username: &str,
    iterations: u32,
    server: Option<String>,
    decryption_key: &DecryptionKey,
) -> Result<Session> {
    let uid = attrs
        .get("uid")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LpError::Xml("missing uid in <ok> response".into()))?;
    let session_id = attrs
        .get("sessionid")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| LpError::Xml("missing sessionid in <ok> response".into()))?;
    let token = attrs.get("token").cloned().unwrap_or_default();
    let accts_version = attrs
        .get("accts_version")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let private_key_enc = attrs
        .get("privatekeyenc")
        .filter(|s| !s.is_empty())
        .cloned();
    let private_key = match &private_key_enc {
        Some(enc) => match PrivateKey::from_lastpass_enc(enc, decryption_key) {
            Ok(pk) => Some(pk),
            Err(e) => {
                tracing::warn!("could not decrypt privatekeyenc: {e}");
                None
            }
        },
        None => None,
    };

    Ok(Session {
        uid,
        session_id: Zeroizing::new(session_id),
        token: Zeroizing::new(token),
        server,
        accts_version,
        iterations,
        username: username.to_string(),
        private_key,
        private_key_enc,
    })
}

fn has_capability(caps: &str, needle: &str) -> bool {
    caps.split(',').any(|c| c.trim().eq_ignore_ascii_case(needle))
}

#[allow(clippy::too_many_arguments)]
fn interpret_login_error(
    attrs: &HashMap<String, String>,
    server: Option<String>,
    username: String,
    iterations: u32,
    trusted_id: Option<String>,
    login_key: LoginKey,
    decryption_key: DecryptionKey,
    previous_otp_kind: Option<&MfaKind>,
) -> Result<LoginOutcome> {
    let cause = attrs.get("cause").map(String::as_str).unwrap_or("");
    let raw_message = attrs
        .get("message")
        .map(String::as_str)
        .unwrap_or("")
        .replace(" Upgrade your browser extension so you can enter it.", "");
    let message = if raw_message.is_empty() {
        format!("Login failed ({cause})")
    } else {
        raw_message
    };

    tracing::warn!(
        cause = cause,
        outofbandname = attrs.get("outofbandname").map(String::as_str).unwrap_or(""),
        capabilities = attrs.get("capabilities").map(String::as_str).unwrap_or(""),
        "LastPass login.php returned non-ok response"
    );

    match cause {
        "outofbandrequired" => {
            let provider_name = attrs
                .get("outofbandname")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "LastPass Authenticator".into());
            let caps = attrs
                .get("capabilities")
                .map(String::as_str)
                .unwrap_or("outofband,passcode");
            let can_oob = has_capability(caps, "outofband");
            let can_passcode = has_capability(caps, "passcode");

            // Exact match to lastpass-cli/endpoints-login.c:
            // If the provider only advertises "passcode" (no "outofband" push),
            // prompt immediately for an OTP passcode instead of polling outofbandrequest=1.
            if !can_oob && can_passcode {
                return Ok(LoginOutcome::MfaOtpRequired(MfaChallenge {
                    kind: MfaKind::OutOfBandPasscode(format!("{provider_name} OTP")),
                    message: format!("Enter your {provider_name} verification code."),
                    is_retry_error: false,
                    server,
                    username,
                    iterations,
                    trusted_id,
                    login_key,
                    decryption_key,
                }));
            }

            let retry_id = attrs.get("retryid").filter(|s| !s.is_empty()).cloned();
            Ok(LoginOutcome::MfaOutOfBandPending(OobChallenge {
                provider_name,
                retry_id,
                can_fallback_to_otp: can_passcode,
                server,
                username,
                iterations,
                trusted_id,
                login_key,
                decryption_key,
            }))
        }
        "googleauthrequired"
        | "microsoftauthrequired"
        | "yubikeyrequired"
        | "duorequired"
        | "sesameotprequired"
        | "sesamerequired"
        | "otprequired" => {
            let kind = match cause {
                "googleauthrequired" => MfaKind::GoogleAuthenticator,
                "microsoftauthrequired" => MfaKind::MicrosoftAuthenticator,
                "yubikeyrequired" | "otprequired" => MfaKind::Yubikey,
                "duorequired" => MfaKind::Duo,
                "sesameotprequired" | "sesamerequired" => MfaKind::Sesame,
                _ => MfaKind::GenericOtp("One-Time Passcode".into()),
            };
            Ok(LoginOutcome::MfaOtpRequired(MfaChallenge {
                kind,
                message,
                is_retry_error: false,
                server,
                username,
                iterations,
                trusted_id,
                login_key,
                decryption_key,
            }))
        }
        "googleauthfailed"
        | "microsoftauthfailed"
        | "yubikeyfailed"
        | "otpfailed"
        | "sesameotpfailed"
        | "multifactorresponsefailed" => {
            let (kind, msg, is_retry) = if let Some(prev) = previous_otp_kind {
                (
                    prev.clone(),
                    "Invalid multifactor code; please try again.".to_string(),
                    true,
                )
            } else {
                match cause {
                    "googleauthfailed" => (
                        MfaKind::GoogleAuthenticator,
                        "Enter your Google Authenticator code.".to_string(),
                        false,
                    ),
                    "microsoftauthfailed" => (
                        MfaKind::MicrosoftAuthenticator,
                        "Enter your Microsoft Authenticator code.".to_string(),
                        false,
                    ),
                    "yubikeyfailed" | "otpfailed" => (
                        MfaKind::Yubikey,
                        "Touch your YubiKey or enter your one-time code.".to_string(),
                        false,
                    ),
                    "sesameotpfailed" => (
                        MfaKind::Sesame,
                        "Enter your Sesame OTP code.".to_string(),
                        false,
                    ),
                    _ => (
                        MfaKind::OutOfBandPasscode("Authenticator Passcode".to_string()),
                        "Push MFA did not complete. Enter the 6-digit code from your authenticator app.".to_string(),
                        false,
                    ),
                }
            };
            Ok(LoginOutcome::MfaOtpRequired(MfaChallenge {
                kind,
                message: msg,
                is_retry_error: is_retry,
                server,
                username,
                iterations,
                trusted_id,
                login_key,
                decryption_key,
            }))
        }
        "unknown_device" | "email_verification" | "verify_email" => Err(LpError::Auth(
            "New device verification required: check your email from LastPass, click 'Verify new device', then sign in again."
                .into(),
        )),
        _ => Err(LpError::Auth(if cause.is_empty() {
            message
        } else {
            format!("{message} [{cause}]")
        })),
    }
}

fn default_trust_label() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "linux".to_string());
    format!("{host} - Linux LPVault")
}
