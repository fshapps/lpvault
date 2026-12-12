use std::collections::HashMap;

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::{LpError, Result};

/// Parsed `<ok .../>` or `<error .../>` element from LastPass XML API responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastPassXmlResponse {
    Ok(HashMap<String, String>),
    Error(HashMap<String, String>),
}

/// Parse LastPass XML responses of the form `<response><ok .../></response>` or
/// `<response><error cause="..." message="..."/></response>`, as well as direct root `<ok>`/`<error>`.
pub fn parse_xml_response(xml_body: &str) -> Result<LastPassXmlResponse> {
    let mut reader = Reader::from_str(xml_body);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if tag == "ok" || tag == "error" {
                    let mut attrs = HashMap::new();
                    for attr in e.attributes().flatten() {
                        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                        let val = attr
                            .unescape_value()
                            .map(|c| c.into_owned())
                            .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
                        attrs.insert(key, val);
                    }
                    return Ok(if tag == "ok" {
                        LastPassXmlResponse::Ok(attrs)
                    } else {
                        LastPassXmlResponse::Error(attrs)
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(LpError::Xml(format!("malformed LastPass XML: {e}"))),
            _ => {}
        }
        buf.clear();
    }

    Err(LpError::Xml(
        "LastPass XML response contained neither <ok> nor <error>".into(),
    ))
}

/// Validate a `<lastpass rc="OK">` XML response returned by `lastpass/api.php`.
pub fn parse_api_response_ok(xml_body: &str) -> Result<()> {
    let mut reader = Reader::from_str(xml_body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if tag == "lastpass" {
                    for attr in e.attributes().flatten() {
                        let key = String::from_utf8_lossy(attr.key.as_ref());
                        if key == "rc" {
                            let val = attr
                                .unescape_value()
                                .map(|c| c.into_owned())
                                .unwrap_or_default();
                            if val != "OK" {
                                return Err(LpError::Server(format!(
                                    "LastPass API returned error rc='{val}': {xml_body}"
                                )));
                            }
                        }
                    }
                    return Ok(());
                }
                if tag == "error" {
                    return Err(LpError::Server(format!(
                        "LastPass API returned error: {xml_body}"
                    )));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(LpError::Xml(format!("malformed LastPass API XML: {e}"))),
            _ => {}
        }
        buf.clear();
    }

    Err(LpError::Xml(format!(
        "unexpected LastPass API response (missing <lastpass> element): {xml_body}"
    )))
}

/// Extract an `aid` attribute from `<result action="add" aid="..."/>` or `<data ... aid="..."/>`
/// returned by `show_website.php`.
pub fn parse_upsert_account_id(xml_body: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml_body);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref());
                    if key == "aid" {
                        if let Ok(val) = attr.unescape_value() {
                            let s = val.trim().to_string();
                            if !s.is_empty() && s != "0" {
                                return Some(s);
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ok_response() {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<response><ok uid="12345" sessionid="abc" token="tok==" accts_version="99" privatekeyenc="deadbeef"/></response>"#;
        match parse_xml_response(body).unwrap() {
            LastPassXmlResponse::Ok(map) => {
                assert_eq!(map.get("uid").map(String::as_str), Some("12345"));
                assert_eq!(map.get("token").map(String::as_str), Some("tok=="));
                assert_eq!(map.get("accts_version").map(String::as_str), Some("99"));
            }
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn parses_error_response() {
        let body = r#"<response><error cause="outofbandrequired" outofbandname="LastPass Authenticator" outofbandtype="lastpassauth" retryid="r123" /></response>"#;
        match parse_xml_response(body).unwrap() {
            LastPassXmlResponse::Error(map) => {
                assert_eq!(map.get("cause").map(String::as_str), Some("outofbandrequired"));
                assert_eq!(map.get("retryid").map(String::as_str), Some("r123"));
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }
}
