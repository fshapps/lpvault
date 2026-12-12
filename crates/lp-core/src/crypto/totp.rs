use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{LpError, Result};

/// Supported HMAC algorithms for RFC 6238 TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// Parsed TOTP configuration for a vault account.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
    pub issuer: Option<String>,
    pub label: Option<String>,
}

impl std::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .field("issuer", &self.issuer)
            .field("label", &self.label)
            .finish()
    }
}

/// Generated one-time code and remaining validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

impl TotpCode {
    /// Format a 6-digit code as `"123 456"` or 8-digit code as `"1234 5678"` for readability.
    pub fn formatted(&self) -> String {
        let mid = self.code.len() / 2;
        if self.code.len() >= 6 {
            format!("{} {}", &self.code[..mid], &self.code[mid..])
        } else {
            self.code.clone()
        }
    }
}

impl TotpConfig {
    /// Parse either a full `otpauth://totp/...` URI or a raw Base32 secret string.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(LpError::Totp("TOTP secret is empty".into()));
        }

        if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
            Self::parse_otpauth_uri(trimmed)
        } else {
            let secret = decode_base32_secret(trimmed)?;
            Ok(Self {
                secret: Zeroizing::new(secret),
                digits: 6,
                period: 30,
                algorithm: TotpAlgorithm::Sha1,
                issuer: None,
                label: None,
            })
        }
    }

    fn parse_otpauth_uri(uri: &str) -> Result<Self> {
        let url = Url::parse(uri)
            .map_err(|e| LpError::Totp(format!("invalid otpauth URI: {e}")))?;
        if url.host_str() != Some("totp") {
            return Err(LpError::Totp(format!(
                "unsupported otpauth type: {:?}",
                url.host_str()
            )));
        }

        let mut secret_str = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut issuer = None;

        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "secret" => secret_str = Some(v.into_owned()),
                "digits" => {
                    digits = v
                        .parse::<u32>()
                        .map_err(|_| LpError::Totp(format!("invalid digits: {v}")))?;
                    if !(6..=8).contains(&digits) {
                        return Err(LpError::Totp(format!("unsupported TOTP digits: {digits}")));
                    }
                }
                "period" => {
                    period = v
                        .parse::<u64>()
                        .map_err(|_| LpError::Totp(format!("invalid period: {v}")))?;
                    if period == 0 {
                        return Err(LpError::Totp("TOTP period must be > 0".into()));
                    }
                }
                "algorithm" => {
                    algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        other => {
                            return Err(LpError::Totp(format!(
                                "unsupported TOTP algorithm: {other}"
                            )))
                        }
                    };
                }
                "issuer" => issuer = Some(v.into_owned()),
                _ => {}
            }
        }

        let secret_raw =
            secret_str.ok_or_else(|| LpError::Totp("otpauth URI missing secret parameter".into()))?;
        let secret = decode_base32_secret(&secret_raw)?;
        let label = url
            .path()
            .trim_start_matches('/')
            .to_string();

        Ok(Self {
            secret: Zeroizing::new(secret),
            digits,
            period,
            algorithm,
            issuer,
            label: if label.is_empty() { None } else { Some(label) },
        })
    }

    /// Generate the current TOTP code using the system clock.
    pub fn generate_now(&self) -> Result<TotpCode> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| LpError::Totp(format!("system clock before UNIX epoch: {e}")))?
            .as_secs();
        Ok(self.generate_at(now))
    }

    /// Generate the TOTP code for a specific UNIX timestamp in seconds.
    pub fn generate_at(&self, unix_secs: u64) -> TotpCode {
        let counter = unix_secs / self.period;
        let remaining_secs = self.period - (unix_secs % self.period);
        let msg = counter.to_be_bytes();

        let digest: Vec<u8> = match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&self.secret)
                    .expect("HMAC accepts any key size");
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret)
                    .expect("HMAC accepts any key size");
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
            TotpAlgorithm::Sha512 => {
                let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&self.secret)
                    .expect("HMAC accepts any key size");
                mac.update(&msg);
                mac.finalize().into_bytes().to_vec()
            }
        };

        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);

        let modulo = 10u32.pow(self.digits);
        let code = format!("{:0width$}", binary % modulo, width = self.digits as usize);

        TotpCode {
            code,
            remaining_secs,
            period: self.period,
        }
    }
}

fn decode_base32_secret(raw: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(LpError::Totp("empty Base32 secret".into()));
    }
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| LpError::Totp(format!("invalid Base32 TOTP secret: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vector for SHA-1 ("12345678901234567890" = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ).
    #[test]
    fn rfc6238_sha1_vectors() {
        let cfg = TotpConfig::parse(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1",
        )
        .unwrap();
        assert_eq!(cfg.generate_at(59).code, "94287082");
        assert_eq!(cfg.generate_at(1_111_111_109).code, "07081804");
        assert_eq!(cfg.generate_at(1_234_567_890).code, "89005924");
        assert_eq!(cfg.generate_at(2_000_000_000).code, "69279037");
    }

    #[test]
    fn raw_base32_and_formatting() {
        let cfg = TotpConfig::parse("jbsw y3dp ehpk 3pxp").unwrap();
        let code = cfg.generate_at(1_700_000_000);
        assert_eq!(code.code.len(), 6);
        assert_eq!(code.formatted().len(), 7);
        assert!(code.remaining_secs >= 1 && code.remaining_secs <= 30);
    }
}
