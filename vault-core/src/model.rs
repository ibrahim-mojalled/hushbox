//! Entry records stored inside the encrypted vault payload.
//!
//! [`EntrySummary`] and [`EntryView`] are the only shapes a command returns
//! for a list or an open entry. They have no password, notes, or TOTP secret.

use serde::{Deserialize, Serialize};

use crate::totp::TotpAlgorithm;

/// What kind of record this is. A record may contain only a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// A login, which may still have an empty password.
    Login,
    /// A note.
    Note,
    /// A file, which may have no attachment yet.
    File,
}

/// TOTP parameters stored inside an entry. The secret stays in the ciphertext.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpRecord {
    /// Base32 secret.
    pub secret: String,
    /// HMAC algorithm.
    pub algorithm: TotpAlgorithm,
    /// Digits, 6 through 8.
    pub digits: u8,
    /// Step length in seconds.
    pub period: u64,
    /// Issuer, when the user set one.
    pub issuer: Option<String>,
    /// Account label.
    pub account: String,
}

impl std::fmt::Debug for TotpRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpRecord")
            .field("secret", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish()
    }
}

/// One extra labelled value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    /// Field label.
    pub label: String,
    /// Field value. Omitted from [`EntryView`] when `hidden` is set.
    pub value: String,
    /// Whether the value is revealed only on request.
    pub hidden: bool,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomField")
            .field("label", &self.label)
            .field("value", &"<redacted>")
            .field("hidden", &self.hidden)
            .finish()
    }
}

/// An attachment reference. The bytes live in the blob table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    /// Blob id, as 32 hex characters.
    pub blob_id: String,
    /// File name only. The source path is not stored.
    pub filename: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Media type.
    pub mime: String,
}

/// The encrypted JSON document for one entry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// 32 hex characters, assigned by the vault when empty.
    pub id: String,
    /// Record kind.
    pub kind: EntryKind,
    /// Display name. This is the only required field.
    pub name: String,
    /// Login username.
    #[serde(default)]
    pub username: String,
    /// Login password.
    #[serde(default)]
    pub password: String,
    /// Associated websites.
    #[serde(default)]
    pub websites: Vec<String>,
    /// Associated application name.
    #[serde(default)]
    pub app: String,
    /// TOTP parameters, when the entry has a code.
    #[serde(default)]
    pub totp: Option<TotpRecord>,
    /// Recovery codes.
    #[serde(default)]
    pub recovery_codes: Vec<String>,
    /// Free-form notes.
    #[serde(default)]
    pub notes: String,
    /// Extra fields.
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    /// Attachment metadata.
    #[serde(default)]
    pub attachments: Vec<AttachmentRef>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether the entry is marked favorite.
    #[serde(default)]
    pub favorite: bool,
    /// Unix seconds when the entry was created.
    pub created_at: i64,
    /// Unix seconds when the entry was last saved.
    pub updated_at: i64,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Entry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("websites", &self.websites)
            .field("app", &self.app)
            .field("totp", &self.totp)
            .field("recovery_codes", &"<redacted>")
            .field("notes", &"<redacted>")
            .field("custom_fields", &self.custom_fields)
            .field("attachments", &self.attachments)
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// A list row. Serializing it cannot include a secret field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntrySummary {
    /// Entry id.
    pub id: String,
    /// Record kind.
    pub kind: EntryKind,
    /// Display name.
    pub name: String,
    /// Username. This is not a hidden field.
    pub username: String,
    /// Websites.
    pub websites: Vec<String>,
    /// Application name.
    pub app: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Favorite flag.
    pub favorite: bool,
    /// Last update, as Unix seconds.
    pub updated_at: i64,
}

/// One custom field as the open entry shows it.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CustomFieldView {
    /// Field label.
    pub label: String,
    /// Whether the value is hidden until reveal.
    pub hidden: bool,
    /// Present only when the field is not hidden.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl std::fmt::Debug for CustomFieldView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomFieldView")
            .field("label", &self.label)
            .field("hidden", &self.hidden)
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The open entry, with secrets removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryView {
    /// Entry id.
    pub id: String,
    /// Record kind.
    pub kind: EntryKind,
    /// Display name.
    pub name: String,
    /// Username.
    pub username: String,
    /// Websites.
    pub websites: Vec<String>,
    /// Application name.
    pub app: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Favorite flag.
    pub favorite: bool,
    /// Creation time.
    pub created_at: i64,
    /// Last update.
    pub updated_at: i64,
    /// Whether a password is stored.
    pub has_password: bool,
    /// Whether notes are stored.
    pub has_notes: bool,
    /// Whether a TOTP secret is stored.
    pub has_totp: bool,
    /// TOTP digits, when a code is configured.
    pub totp_digits: Option<u8>,
    /// TOTP period, when a code is configured.
    pub totp_period: Option<u64>,
    /// How many recovery codes are stored.
    pub recovery_code_count: usize,
    /// Custom fields, with hidden values removed.
    pub custom_fields: Vec<CustomFieldView>,
    /// Attachment metadata.
    pub attachments: Vec<AttachmentRef>,
}

/// One secret the caller asked to reveal or copy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "field", rename_all = "snake_case")]
pub enum SecretField {
    /// The password.
    Password,
    /// The notes.
    Notes,
    /// The TOTP secret.
    TotpSecret,
    /// One recovery code.
    RecoveryCode {
        /// Index into the recovery-code list.
        index: usize,
    },
    /// One hidden custom field.
    Custom {
        /// Index into the custom-field list.
        index: usize,
    },
}

/// Why an entry document was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModelError {
    /// The name was empty or a field was too large.
    #[error("the entry is not valid")]
    Invalid,
    /// The requested secret is not on the entry.
    #[error("that item was not found")]
    NotFound,
}

impl Entry {
    /// List-row view of this entry.
    pub fn summary(&self) -> EntrySummary {
        EntrySummary {
            id: self.id.clone(),
            kind: self.kind,
            name: self.name.clone(),
            username: self.username.clone(),
            websites: self.websites.clone(),
            app: self.app.clone(),
            tags: self.tags.clone(),
            favorite: self.favorite,
            updated_at: self.updated_at,
        }
    }

    /// Open-entry view with secrets removed.
    pub fn view(&self) -> EntryView {
        EntryView {
            id: self.id.clone(),
            kind: self.kind,
            name: self.name.clone(),
            username: self.username.clone(),
            websites: self.websites.clone(),
            app: self.app.clone(),
            tags: self.tags.clone(),
            favorite: self.favorite,
            created_at: self.created_at,
            updated_at: self.updated_at,
            has_password: !self.password.is_empty(),
            has_notes: !self.notes.is_empty(),
            has_totp: self.totp.is_some(),
            totp_digits: self.totp.as_ref().map(|totp| totp.digits),
            totp_period: self.totp.as_ref().map(|totp| totp.period),
            recovery_code_count: self.recovery_codes.len(),
            custom_fields: self
                .custom_fields
                .iter()
                .map(|field| CustomFieldView {
                    label: field.label.clone(),
                    hidden: field.hidden,
                    value: if field.hidden {
                        None
                    } else {
                        Some(field.value.clone())
                    },
                })
                .collect(),
            attachments: self.attachments.clone(),
        }
    }

    /// Return exactly one secret.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError::NotFound`] when the entry has no such field.
    pub fn reveal(&self, field: &SecretField) -> Result<String, ModelError> {
        match field {
            SecretField::Password => Ok(self.password.clone()),
            SecretField::Notes => Ok(self.notes.clone()),
            SecretField::TotpSecret => self
                .totp
                .as_ref()
                .map(|totp| totp.secret.clone())
                .ok_or(ModelError::NotFound),
            SecretField::RecoveryCode { index } => self
                .recovery_codes
                .get(*index)
                .cloned()
                .ok_or(ModelError::NotFound),
            SecretField::Custom { index } => self
                .custom_fields
                .get(*index)
                .map(|field| field.value.clone())
                .ok_or(ModelError::NotFound),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ModelError> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 512 {
            return Err(ModelError::Invalid);
        }
        if self.username.chars().count() > 512
            || self.password.len() > 1024
            || self.notes.len() > 100_000
            || self.websites.len() > 64
            || self.tags.len() > 64
            || self.custom_fields.len() > 64
            || self.recovery_codes.len() > 64
            || self.attachments.len() > 32
        {
            return Err(ModelError::Invalid);
        }
        Ok(())
    }
}

/// True when a JSON object, at any depth, has one of these keys.
#[cfg(test)]
pub(crate) fn json_has_key(value: &serde_json::Value, banned: &[&str]) -> bool {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(key, child)| banned.contains(&key.as_str()) || json_has_key(child, banned)),
        serde_json::Value::Array(items) => items.iter().any(|item| json_has_key(item, banned)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Entry {
        Entry {
            id: "ab".repeat(16),
            kind: EntryKind::Login,
            name: "Mail".to_string(),
            username: "ada".to_string(),
            password: "super-secret-password".to_string(),
            websites: vec!["https://example.com".to_string()],
            app: "Mail".to_string(),
            totp: Some(TotpRecord {
                secret: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                issuer: Some("Example".to_string()),
                account: "ada".to_string(),
            }),
            recovery_codes: vec!["code-one".to_string()],
            notes: "private-note-text".to_string(),
            custom_fields: vec![CustomField {
                label: "pin".to_string(),
                value: "hidden-pin-value".to_string(),
                hidden: true,
            }],
            attachments: vec![],
            tags: vec!["work".to_string()],
            favorite: true,
            created_at: 10,
            updated_at: 20,
        }
    }

    #[test]
    fn summaries_and_views_serialize_without_secrets() {
        let entry = sample();
        for value in [
            serde_json::to_value(entry.summary()).expect("summary"),
            serde_json::to_value(entry.view()).expect("view"),
        ] {
            assert!(!json_has_key(
                &value,
                &["password", "notes", "secret", "totp", "recovery_codes"]
            ));
            let text = value.to_string();
            assert!(!text.contains("super-secret-password"));
            assert!(!text.contains("private-note-text"));
            assert!(!text.contains("JBSWY3DPEHPK3PXP"));
            assert!(!text.contains("hidden-pin-value"));
            assert!(!text.contains("code-one"));
        }
        let debug = format!("{entry:?}");
        assert!(!debug.contains("super-secret-password"));
        assert!(!debug.contains("private-note-text"));
        assert!(!debug.contains("JBSWY3DPEHPK3PXP"));
        assert!(!debug.contains("hidden-pin-value"));
        assert!(!debug.contains("code-one"));
        assert!(debug.contains("<redacted>"));
        assert_eq!(
            entry.reveal(&SecretField::Password).expect("password"),
            "super-secret-password"
        );
        assert_eq!(
            entry.reveal(&SecretField::TotpSecret).expect("totp").len(),
            "JBSWY3DPEHPK3PXP".len()
        );
    }
}
