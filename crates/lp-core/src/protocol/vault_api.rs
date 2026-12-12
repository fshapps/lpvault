use crate::blob::models::{Account, Vault};
use crate::blob::parser::parse_vault_blob;
use crate::crypto::{
    cipher::encrypt_form_cbc_b64,
    kdf::{DecryptionKey, KEY_LEN},
};
use crate::error::{LpError, Result};
use crate::protocol::{auth::Session, client::LastPassClient, xml::parse_upsert_account_id};

const PLUGIN_VERSION_STR: &str = "1.6.1";

impl LastPassClient {
    /// Download the raw encrypted binary vault blob from `getaccts.php`.
    pub async fn fetch_vault_blob(&self, session: &Session) -> Result<Vec<u8>> {
        let url = self.endpoint_url(session.server.as_deref(), "getaccts.php")?;
        let resp = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&[
                ("mobile", "1"),
                ("requestsrc", "cli"),
                ("hasplugin", PLUGIN_VERSION_STR),
            ])
            .send()
            .await?;

        if resp.status().as_u16() == 403 {
            return Err(LpError::SessionExpired);
        }
        let bytes = resp.error_for_status()?.bytes().await?;
        Ok(bytes.to_vec())
    }

    /// Download and decrypt the user's vault. Returns both the parsed [`Vault`] and the raw
    /// encrypted blob bytes (suitable for persisting to the offline cache).
    pub async fn sync_vault(
        &self,
        session: &Session,
        decryption_key: &DecryptionKey,
    ) -> Result<(Vault, Vec<u8>)> {
        let raw_blob = self.fetch_vault_blob(session).await?;
        let vault = parse_vault_blob(&raw_blob, decryption_key, session.private_key.as_ref())?;
        Ok((vault, raw_blob))
    }

    /// Create (`account.id == "0"`) or update an account via `show_website.php`.
    ///
    /// Sensitive fields (`name`, `grouping`, `username`, `password`, `extra`, `totp`) are
    /// encrypted client-side using AES-256-CBC (`!b64(iv)|b64(ct)`) with either the shared
    /// folder key (if inside a `SHAR`) or the user's [`DecryptionKey`].
    ///
    /// Returns the account ID assigned or confirmed by LastPass.
    pub async fn upsert_account(
        &self,
        session: &Session,
        encryption_key: &[u8; KEY_LEN],
        account: &Account,
    ) -> Result<String> {
        let url = self.endpoint_url(session.server.as_deref(), "show_website.php")?;
        let aid = if account.id.is_empty() {
            "0"
        } else {
            account.id.as_str()
        };

        let enc_name = encrypt_form_cbc_b64(account.name.as_bytes(), encryption_key);
        let enc_group = encrypt_form_cbc_b64(account.group.as_bytes(), encryption_key);
        let enc_user = encrypt_form_cbc_b64(account.username.as_bytes(), encryption_key);
        let enc_pass = encrypt_form_cbc_b64(account.password.expose().as_bytes(), encryption_key);
        let enc_note = encrypt_form_cbc_b64(account.note.expose().as_bytes(), encryption_key);
        let enc_totp = account
            .totp_secret
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| encrypt_form_cbc_b64(t.expose().as_bytes(), encryption_key))
            .unwrap_or_default();

        let url_field = if account.is_secure_note && account.url.is_empty() {
            "http://sn".to_string()
        } else {
            account.url.clone()
        };
        let url_hex = hex::encode(url_field.as_bytes());

        let mut params = vec![
            ("extjs".to_string(), "1".to_string()),
            ("token".to_string(), session.token.to_string()),
            ("method".to_string(), "cli".to_string()),
            ("aid".to_string(), aid.to_string()),
            ("name".to_string(), enc_name),
            ("grouping".to_string(), enc_group),
            ("url".to_string(), url_hex),
            ("username".to_string(), enc_user),
            ("password".to_string(), enc_pass),
            ("extra".to_string(), enc_note),
            ("fav".to_string(), if account.favorite { "1" } else { "0" }.into()),
            (
                "pwprotect".to_string(),
                if account.pw_protect { "on" } else { "off" }.into(),
            ),
            ("totp".to_string(), enc_totp),
            ("save_all".to_string(), "1".to_string()),
        ];

        if let Some(share_id) = &account.share_id {
            params.push(("sharedfolderid".to_string(), share_id.clone()));
        }

        let resp = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&params)
            .send()
            .await?;
        if resp.status().as_u16() == 403 {
            return Err(LpError::SessionExpired);
        }
        let body = resp.error_for_status()?.text().await?;
        if body.contains("<error") {
            return Err(LpError::Server(format!(
                "show_website.php upsert failed: {body}"
            )));
        }

        Ok(parse_upsert_account_id(&body).unwrap_or_else(|| aid.to_string()))
    }

    /// Delete an account from LastPass via `show_website.php?delete=1`.
    pub async fn delete_account(
        &self,
        session: &Session,
        account_id: &str,
        share_id: Option<&str>,
    ) -> Result<()> {
        let url = self.endpoint_url(session.server.as_deref(), "show_website.php")?;
        let mut params = vec![
            ("extjs".to_string(), "1".to_string()),
            ("delete".to_string(), "1".to_string()),
            ("aid".to_string(), account_id.to_string()),
            ("token".to_string(), session.token.to_string()),
            ("method".to_string(), "cli".to_string()),
        ];
        if let Some(sid) = share_id {
            params.push(("sharedfolderid".to_string(), sid.to_string()));
        }

        let resp = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&params)
            .send()
            .await?;
        if resp.status().as_u16() == 403 {
            return Err(LpError::SessionExpired);
        }
        let body = resp.error_for_status()?.text().await?;
        if body.contains("<error") {
            return Err(LpError::Server(format!(
                "show_website.php delete failed: {body}"
            )));
        }
        Ok(())
    }

    /// Move an existing account between the personal vault and a shared folder (or between two
    /// shared folders) using `lastpass/api.php` (`cmd=uploadaccounts`), matching
    /// `lastpass-cli/endpoints-share.c::lastpass_share_move`.
    ///
    /// `dest_key` must be the destination shared folder's 32-byte key (if `account.share_id` is
    /// `Some`) or the user's personal [`DecryptionKey`] (if moving to the personal vault).
    pub async fn move_account_share(
        &self,
        session: &Session,
        dest_key: &[u8; KEY_LEN],
        account: &Account,
        orig_share_id: Option<&str>,
    ) -> Result<()> {
        if account.share_id.as_deref() == orig_share_id {
            return Ok(());
        }

        let url = self.endpoint_url(session.server.as_deref(), "lastpass/api.php")?;
        let enc_name = encrypt_form_cbc_b64(account.name.as_bytes(), dest_key);
        let enc_group = encrypt_form_cbc_b64(account.group.as_bytes(), dest_key);
        let enc_user = encrypt_form_cbc_b64(account.username.as_bytes(), dest_key);
        let enc_pass = encrypt_form_cbc_b64(account.password.expose().as_bytes(), dest_key);
        let enc_note = encrypt_form_cbc_b64(account.note.expose().as_bytes(), dest_key);
        let enc_totp = account
            .totp_secret
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| encrypt_form_cbc_b64(t.expose().as_bytes(), dest_key))
            .unwrap_or_default();

        let url_field = if account.is_secure_note && account.url.is_empty() {
            "http://sn".to_string()
        } else {
            account.url.clone()
        };
        let url_hex = hex::encode(url_field.as_bytes());

        let mut params = vec![
            ("token".to_string(), session.token.to_string()),
            ("cmd".to_string(), "uploadaccounts".to_string()),
            ("aid0".to_string(), account.id.clone()),
            ("name0".to_string(), enc_name),
            ("grouping0".to_string(), enc_group),
            ("url0".to_string(), url_hex),
            ("username0".to_string(), enc_user),
            ("password0".to_string(), enc_pass),
            (
                "pwprotect0".to_string(),
                if account.pw_protect { "on" } else { "off" }.into(),
            ),
            ("extra0".to_string(), enc_note),
            ("totp0".to_string(), enc_totp),
            ("todelete".to_string(), account.id.clone()),
        ];

        if let Some(dest_sid) = &account.share_id {
            params.push(("sharedfolderid".to_string(), dest_sid.clone()));
        }
        if let Some(orig_sid) = orig_share_id {
            params.push(("origsharedfolderid".to_string(), orig_sid.to_string()));
        }

        let resp = self
            .http()
            .post(url)
            .header(
                reqwest::header::COOKIE,
                format!("PHPSESSID={}", session.session_id.as_str()),
            )
            .form(&params)
            .send()
            .await?;
        if resp.status().as_u16() == 403 {
            return Err(LpError::SessionExpired);
        }
        let body = resp.error_for_status()?.text().await?;
        crate::protocol::xml::parse_api_response_ok(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::demo::{build_demo_vault_blob, DEMO_EMAIL, DEMO_ITERATIONS, DEMO_PASSWORD};
    use crate::protocol::auth::{LoginOutcome, MfaKind};
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn full_mock_login_mfa_sync_and_crud_flow() {
        let server = MockServer::start().await;
        let client = LastPassClient::with_base_url(&server.uri(), true).unwrap();

        // 1. iterations.php
        Mock::given(method("POST"))
            .and(path("/iterations.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string(DEMO_ITERATIONS.to_string()))
            .mount(&server)
            .await;

        // 2. Second login.php with OTP -> <ok> (higher priority so it matches before the initial challenge mock)
        Mock::given(method("POST"))
            .and(path("/login.php"))
            .and(body_string_contains("otp=123456"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><ok uid="777" sessionid="sess-xyz" token="csrf-tok" accts_version="42"/></response>"#,
            ))
            .with_priority(1)
            .mount(&server)
            .await;

        // 3. First login.php without OTP -> googleauthrequired
        Mock::given(method("POST"))
            .and(path("/login.php"))
            .and(body_string_contains("outofbandsupported=1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><error cause="googleauthrequired" message="Enter TOTP code"/></response>"#,
            ))
            .mount(&server)
            .await;

        // 4. getaccts.php -> synthetic encrypted vault blob (verifies PHPSESSID cookie)
        let dk = DecryptionKey::derive(DEMO_EMAIL, DEMO_PASSWORD, DEMO_ITERATIONS).unwrap();
        let (blob_bytes, _pk) = build_demo_vault_blob(&dk);
        Mock::given(method("POST"))
            .and(path("/getaccts.php"))
            .and(wiremock::matchers::header("cookie", "PHPSESSID=sess-xyz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob_bytes))
            .mount(&server)
            .await;

        // 5. show_website.php upsert -> returns new aid
        Mock::given(method("POST"))
            .and(path("/show_website.php"))
            .and(body_string_contains("aid=0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"<response><result action="add" aid="55555"/></response>"#),
            )
            .mount(&server)
            .await;

        // 6. show_website.php delete
        Mock::given(method("POST"))
            .and(path("/show_website.php"))
            .and(body_string_contains("delete=1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"<response><result action="delete" aid="55555"/></response>"#),
            )
            .mount(&server)
            .await;

        // Execute login -> OTP challenge
        let outcome = client.login(DEMO_EMAIL, DEMO_PASSWORD, None).await.unwrap();
        let challenge = match outcome {
            LoginOutcome::MfaOtpRequired(c) => {
                assert_eq!(c.kind, MfaKind::GoogleAuthenticator);
                c
            }
            other => panic!("expected MfaOtpRequired, got {other:?}"),
        };

        // Submit OTP -> Authenticated
        let (session, key) = match client.submit_otp(&challenge, "123456", false).await.unwrap() {
            LoginOutcome::Authenticated {
                session,
                decryption_key,
            } => (session, decryption_key),
            other => panic!("expected Authenticated, got {other:?}"),
        };
        assert_eq!(session.uid, "777");

        // Sync vault (personal items decrypt cleanly even without privatekeyenc; undecryptable SHAR safely skipped)
        let (vault, _raw) = client.sync_vault(&session, &key).await.unwrap();
        assert_eq!(vault.version, 42);
        assert!(vault.accounts.iter().any(|a| a.name == "GitHub"));
        assert_eq!(vault.shares.len(), 0);

        // Create account
        let new_acc = Account::new_login("Example", "https://example.com", "alice", "s3cr3t!");
        let assigned_id = client
            .upsert_account(&session, key.as_bytes(), &new_acc)
            .await
            .unwrap();
        assert_eq!(assigned_id, "55555");

        // Delete account
        client
            .delete_account(&session, &assigned_id, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn oob_passcode_only_prompts_otp_directly() {
        let server = MockServer::start().await;
        let client = LastPassClient::with_base_url(&server.uri(), true).unwrap();

        Mock::given(method("POST"))
            .and(path("/iterations.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string("100"))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/login.php"))
            .and(body_string_contains("outofbandrequest=0"))
            .and(body_string_contains("otp=654321"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><ok uid="888" sessionid="sess-oob" token="tok-oob" accts_version="1"/></response>"#,
            ))
            .with_priority(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/login.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><error cause="outofbandrequired" outofbandname="Google Authenticator" capabilities="passcode"/></response>"#,
            ))
            .mount(&server)
            .await;

        let outcome = client.login(DEMO_EMAIL, DEMO_PASSWORD, None).await.unwrap();
        let challenge = match outcome {
            LoginOutcome::MfaOtpRequired(c) => {
                assert!(c.kind.is_oob_passcode());
                c
            }
            other => panic!("expected MfaOtpRequired for passcode-only OOB, got {other:?}"),
        };

        let res = client.submit_otp(&challenge, "654321", true).await.unwrap();
        assert!(matches!(res, LoginOutcome::Authenticated { .. }));
    }

    #[tokio::test]
    async fn oob_push_failure_falls_back_to_otp_passcode() {
        let server = MockServer::start().await;
        let client = LastPassClient::with_base_url(&server.uri(), true).unwrap();

        Mock::given(method("POST"))
            .and(path("/iterations.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string("100"))
            .mount(&server)
            .await;

        // Final retry with plain otp=999888 (without outofbandrequest) succeeds
        Mock::given(method("POST"))
            .and(path("/login.php"))
            .and(body_string_contains("otp=999888"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><ok uid="999" sessionid="sess-fb" token="tok-fb" accts_version="2"/></response>"#,
            ))
            .with_priority(1)
            .mount(&server)
            .await;

        // Poll with outofbandrequest=1 fails immediately like lastpass-cli#719
        Mock::given(method("POST"))
            .and(path("/login.php"))
            .and(body_string_contains("outofbandrequest=1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><error cause="multifactorresponsefailed" message="Multifactor authentication failed!"/></response>"#,
            ))
            .with_priority(2)
            .mount(&server)
            .await;

        // Initial login requests OOB push
        Mock::given(method("POST"))
            .and(path("/login.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><error cause="outofbandrequired" outofbandname="LastPass Authenticator" capabilities="outofband,passcode"/></response>"#,
            ))
            .mount(&server)
            .await;

        let oob = match client.login(DEMO_EMAIL, DEMO_PASSWORD, None).await.unwrap() {
            LoginOutcome::MfaOutOfBandPending(c) => c,
            other => panic!("expected MfaOutOfBandPending, got {other:?}"),
        };

        let otp_challenge = match client.poll_oob(&oob, false, true).await.unwrap() {
            LoginOutcome::MfaOtpRequired(c) => c,
            other => panic!("expected automatic fallback to MfaOtpRequired, got {other:?}"),
        };

        let res = client.submit_otp(&otp_challenge, "999888", true).await.unwrap();
        assert!(matches!(res, LoginOutcome::Authenticated { .. }));
    }

    #[tokio::test]
    async fn shared_folder_upsert_and_move_account_flow() {
        let server = MockServer::start().await;
        let client = LastPassClient::with_base_url(&server.uri(), true).unwrap();

        Mock::given(method("POST"))
            .and(path("/iterations.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string("100"))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/login.php"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<response><ok uid="55" sessionid="sess-sh" token="tok-sh" accts_version="5"/></response>"#,
            ))
            .mount(&server)
            .await;

        // Creating an item in shared folder 9001 must send sharedfolderid=9001
        Mock::given(method("POST"))
            .and(path("/show_website.php"))
            .and(body_string_contains("sharedfolderid=9001"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"<response><result action="add" aid="88888"/></response>"#),
            )
            .mount(&server)
            .await;

        // Moving an item from shared folder 9001 to personal vault calls lastpass/api.php
        Mock::given(method("POST"))
            .and(path("/lastpass/api.php"))
            .and(body_string_contains("cmd=uploadaccounts"))
            .and(body_string_contains("origsharedfolderid=9001"))
            .and(body_string_contains("todelete=88888"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"<lastpass rc="OK"><ok/></lastpass>"#),
            )
            .mount(&server)
            .await;

        let (session, key) = match client.login(DEMO_EMAIL, DEMO_PASSWORD, None).await.unwrap() {
            LoginOutcome::Authenticated {
                session,
                decryption_key,
            } => (session, decryption_key),
            other => panic!("expected Authenticated, got {other:?}"),
        };

        let share_key = [0x5au8; KEY_LEN];
        let mut shared_acc = Account::new_login("Team DB", "https://db.team.local", "ops", "p@ss");
        shared_acc.share_id = Some("9001".to_string());
        shared_acc.share_name = Some("Shared-Engineering".to_string());

        let new_id = client
            .upsert_account(&session, &share_key, &shared_acc)
            .await
            .unwrap();
        assert_eq!(new_id, "88888");

        shared_acc.id = new_id;
        shared_acc.share_id = None;
        shared_acc.share_name = None;
        client
            .move_account_share(&session, key.as_bytes(), &shared_acc, Some("9001"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rejects_ssrf_redirect_host_in_production_mode() {
        let client = LastPassClient::new().unwrap();
        let err = client
            .endpoint_url(Some("evil.example.com"), "login.php")
            .unwrap_err();
        assert!(matches!(err, LpError::InvalidRedirectHost(_)));
    }
}
