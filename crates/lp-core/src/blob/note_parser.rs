use crate::blob::models::ItemKind;

/// Parsed key-value representation of a LastPass Secure Note (`NoteType:...`).
#[derive(Debug, Clone, Default)]
pub struct StructuredNote {
    pub note_type: Option<String>,
    pub fields: Vec<(String, String)>,
    pub freeform_notes: String,
}

impl StructuredNote {
    pub fn item_kind(&self) -> ItemKind {
        match &self.note_type {
            Some(nt) => ItemKind::from_note_type(nt),
            None => ItemKind::SecureNote,
        }
    }

    /// Returns true if a structured note field key likely holds a sensitive value
    /// that should be masked by default in the UI.
    pub fn is_sensitive_field(key: &str) -> bool {
        let lower = key.to_ascii_lowercase();
        lower.contains("number")
            || lower.contains("code")
            || lower.contains("pin")
            || lower.contains("password")
            || lower.contains("passphrase")
            || lower.contains("private key")
            || lower.contains("secret")
            || lower.contains("routing")
            || lower.contains("cvv")
            || lower.contains("security")
    }
}

/// Parse LastPass's structured secure note body (`NoteType:Payment Card\nName on Card:...`).
///
/// If the note does not start with `NoteType:`, returns it as plain `freeform_notes`.
pub fn parse_structured_note(raw: &str) -> StructuredNote {
    let trimmed = raw.trim_start_matches('\u{feff}');
    if !trimmed.starts_with("NoteType:") {
        return StructuredNote {
            note_type: None,
            fields: Vec::new(),
            freeform_notes: raw.to_string(),
        };
    }

    let mut result = StructuredNote::default();
    let mut in_notes = false;
    let mut notes_lines = Vec::new();
    let mut current_multiline_key: Option<String> = None;
    let mut current_multiline_val = String::new();

    for line in trimmed.lines() {
        if in_notes {
            notes_lines.push(line);
            continue;
        }

        if let Some(rest) = line.strip_prefix("Notes:") {
            if let Some(k) = current_multiline_key.take() {
                result.fields.push((k, std::mem::take(&mut current_multiline_val)));
            }
            in_notes = true;
            if !rest.is_empty() {
                notes_lines.push(rest);
            }
            continue;
        }

        if let Some((key, val)) = line.split_once(':') {
            // Check whether this is a plausible LastPass note field header (not a PEM block line).
            let key_trimmed = key.trim();
            let looks_like_key = !key_trimmed.is_empty()
                && key_trimmed.len() <= 48
                && !key_trimmed.starts_with("-----");

            if looks_like_key {
                if let Some(k) = current_multiline_key.take() {
                    result.fields.push((k, std::mem::take(&mut current_multiline_val)));
                }
                if key_trimmed == "NoteType" {
                    result.note_type = Some(val.trim().to_string());
                } else if key_trimmed == "Private Key" || key_trimmed == "Public Key" {
                    current_multiline_key = Some(key_trimmed.to_string());
                    current_multiline_val = val.trim_start().to_string();
                } else if !val.trim().is_empty() {
                    result.fields.push((key_trimmed.to_string(), val.trim().to_string()));
                }
                continue;
            }
        }

        if current_multiline_key.is_some() {
            if !current_multiline_val.is_empty() {
                current_multiline_val.push('\n');
            }
            current_multiline_val.push_str(line);
        }
    }

    if let Some(k) = current_multiline_key.take() {
        result.fields.push((k, current_multiline_val));
    }

    result.freeform_notes = notes_lines.join("\n").trim().to_string();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_payment_card_note() {
        let raw = "NoteType:Payment Card\nName on Card:Ada Lovelace\nNumber:4242424242424242\nSecurity Code:123\nExpiration Date:December,2029\nNotes:Corporate travel card\nBackup line";
        let parsed = parse_structured_note(raw);
        assert_eq!(parsed.note_type.as_deref(), Some("Payment Card"));
        assert_eq!(parsed.item_kind(), ItemKind::PaymentCard);
        assert_eq!(parsed.fields.len(), 4);
        assert_eq!(parsed.freeform_notes, "Corporate travel card\nBackup line");
        assert!(StructuredNote::is_sensitive_field("Security Code"));
        assert!(!StructuredNote::is_sensitive_field("Name on Card"));
    }

    #[test]
    fn preserves_plain_notes() {
        let raw = "Just a normal note\nwith multiple lines.";
        let parsed = parse_structured_note(raw);
        assert!(parsed.note_type.is_none());
        assert!(parsed.fields.is_empty());
        assert_eq!(parsed.freeform_notes, raw);
    }
}
