//! Turn a browser or Apple password export into login entries.
//!
//! The user exports a CSV first. This module does not open a browser profile
//! or the Mac Passwords database. Parsed passwords stay in the returned
//! entries and are not logged.

use std::fs;
use std::path::Path;

use data_encoding::BASE32_NOPAD;
use secrecy::ExposeSecret;

use crate::model::{Entry, EntryKind, TotpRecord};
use crate::session::CommandError;
use crate::totp::{totp_from_base32, totp_from_otpauth, TotpAlgorithm};

/// Largest CSV that will be parsed.
pub(crate) const MAX_IMPORT_BYTES: u64 = 2 * 1024 * 1024;

/// Most logins saved from one file. Further valid rows are counted as skipped.
const MAX_IMPORT_SAVED: usize = 5_000;

const IMPORTED_NAME: &str = "Imported login";

/// One header cell. The page uses `index` when the user assigns a meaning.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportColumn {
    /// Position in the header row, starting at 0.
    pub index: u32,
    /// Header text, shortened for display. Not a data cell.
    pub name: String,
}

/// Which columns the user assigned. Unset columns are ignored.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct ImportMapping {
    /// Display name.
    #[serde(default)]
    pub name: Option<u32>,
    /// Website.
    #[serde(default)]
    pub url: Option<u32>,
    /// Login username.
    #[serde(default)]
    pub username: Option<u32>,
    /// Login password.
    #[serde(default)]
    pub password: Option<u32>,
    /// Notes.
    #[serde(default)]
    pub notes: Option<u32>,
    /// An `otpauth://` link.
    #[serde(default)]
    pub otpauth: Option<u32>,
    /// A bare TOTP secret.
    #[serde(default)]
    pub totp: Option<u32>,
}

/// Counts the page is allowed to show. No row contents.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportPreview {
    /// Which export was recognized, or "This file" when the user mapped columns.
    pub source: String,
    /// Rows that will be saved.
    pub accepted: u32,
    /// Rows that were not saved.
    pub skipped: u32,
    /// True when the header was not a known browser export.
    pub needs_mapping: bool,
    /// Header names. Empty when the file was recognized.
    pub headers: Vec<ImportColumn>,
}

/// What a finished import wrote.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportResult {
    /// Entries written.
    pub saved: u32,
    /// Rows that were not saved.
    pub skipped: u32,
}

pub(crate) struct ParsedImport {
    source: String,
    entries: Vec<Entry>,
    skipped: u32,
}

impl ParsedImport {
    pub(crate) fn preview(&self) -> ImportPreview {
        ImportPreview {
            source: self.source.to_string(),
            accepted: self.entries.len() as u32,
            skipped: self.skipped,
            needs_mapping: false,
            headers: Vec::new(),
        }
    }

    pub(crate) fn into_entries(self) -> (Vec<Entry>, u32, String) {
        (self.entries, self.skipped, self.source)
    }
}

/// The CSV is not UTF-8, or a mapped column does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImportRejected;

/// A recognized export, or only the header row when the user must map columns.
pub(crate) enum CsvLoad {
    /// Browser or Apple export.
    Ready(ParsedImport),
    /// Header names for the mapping screen. No data cells.
    Headers(Vec<ImportColumn>),
}

/// Read a password CSV. A known export is parsed. Anything else returns headers.
pub(crate) fn read_login_csv(path: &Path) -> Result<CsvLoad, CommandError> {
    let bytes = read_bytes(path)?;
    load_login_csv(&bytes).map_err(|_| CommandError::Rejected)
}

/// Read a CSV using columns the user assigned.
pub(crate) fn read_mapped_csv(
    path: &Path,
    mapping: &ImportMapping,
) -> Result<ParsedImport, CommandError> {
    let bytes = read_bytes(path)?;
    parse_mapped_csv(&bytes, mapping).map_err(|_| CommandError::Rejected)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, CommandError> {
    let meta = fs::metadata(path).map_err(|_| CommandError::Unavailable)?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(CommandError::Rejected);
    }
    let bytes = fs::read(path).map_err(|_| CommandError::Unavailable)?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(CommandError::Rejected);
    }
    Ok(bytes)
}

/// Parse a known export, or return the header when the user must map columns.
pub(crate) fn load_login_csv(bytes: &[u8]) -> Result<CsvLoad, ImportRejected> {
    let (header, data) = table(bytes)?;
    if let Some(source) = recognize(&header) {
        Ok(CsvLoad::Ready(collect(
            source.label(),
            columns_for(source, &header),
            &data,
        )))
    } else {
        Ok(CsvLoad::Headers(show_headers(&header)))
    }
}

pub(crate) fn parse_mapped_csv(
    bytes: &[u8],
    mapping: &ImportMapping,
) -> Result<ParsedImport, ImportRejected> {
    let (header, data) = table(bytes)?;
    let columns = columns_from_mapping(&header, mapping)?;
    Ok(collect("This file", columns, &data))
}

#[derive(Clone, Copy)]
enum Source {
    Chrome,
    Firefox,
    Apple,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome, Edge, or Brave",
            Self::Firefox => "Firefox",
            Self::Apple => "Safari or Mac Passwords",
        }
    }

    fn columns(self, header: &[String]) -> Columns {
        let find = |name: &str| -> Option<usize> {
            header
                .iter()
                .position(|cell| cell.trim().eq_ignore_ascii_case(name))
        };
        Columns {
            name: match self {
                Self::Chrome => find("name"),
                Self::Firefox => find("httprealm"),
                Self::Apple => find("title"),
            },
            url: find("url"),
            username: find("username"),
            password: find("password"),
            notes: match self {
                Self::Apple => find("notes"),
                Self::Chrome | Self::Firefox => None,
            },
            otpauth: match self {
                Self::Apple => find("otpauth"),
                Self::Chrome | Self::Firefox => None,
            },
            totp: None,
        }
    }
}

struct Columns {
    name: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    notes: Option<usize>,
    otpauth: Option<usize>,
    totp: Option<usize>,
}

fn columns_for(source: Source, header: &[String]) -> Columns {
    source.columns(header)
}

fn columns_from_mapping(
    header: &[String],
    mapping: &ImportMapping,
) -> Result<Columns, ImportRejected> {
    let picks = [
        mapping.name,
        mapping.url,
        mapping.username,
        mapping.password,
        mapping.notes,
        mapping.otpauth,
        mapping.totp,
    ];
    if mapping.username.is_none() && mapping.password.is_none() {
        return Err(ImportRejected);
    }
    let mut seen = Vec::new();
    for pick in picks.into_iter().flatten() {
        let index = pick as usize;
        if index >= header.len() || index >= 64 || seen.contains(&index) {
            return Err(ImportRejected);
        }
        seen.push(index);
    }
    let as_index = |pick: Option<u32>| pick.map(|index| index as usize);
    Ok(Columns {
        name: as_index(mapping.name),
        url: as_index(mapping.url),
        username: as_index(mapping.username),
        password: as_index(mapping.password),
        notes: as_index(mapping.notes),
        otpauth: as_index(mapping.otpauth),
        totp: as_index(mapping.totp),
    })
}

fn collect(source: &str, columns: Columns, data: &[Vec<String>]) -> ParsedImport {
    let mut entries = Vec::new();
    let mut skipped = 0u32;
    for row in data {
        if row.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if entries.len() >= MAX_IMPORT_SAVED {
            skipped = skipped.saturating_add(1);
            continue;
        }
        match row_entry(&columns, row) {
            Some(entry) => entries.push(entry),
            None => skipped = skipped.saturating_add(1),
        }
    }
    ParsedImport {
        source: source.to_string(),
        entries,
        skipped,
    }
}

fn row_entry(columns: &Columns, row: &[String]) -> Option<Entry> {
    let url = cell(row, columns.url);
    let username = cell(row, columns.username).trim().to_string();
    let password = cell(row, columns.password);
    if username.is_empty() && password.is_empty() {
        return None;
    }
    let mut name = cell(row, columns.name).trim().to_string();
    if name.is_empty() {
        name = site_name(&url);
    }
    if name.is_empty() {
        name = IMPORTED_NAME.to_string();
    }
    name = name.chars().take(512).collect();
    let mut totp =
        totp_record(&cell(row, columns.otpauth)).or_else(|| bare_totp(&cell(row, columns.totp)));
    if let Some(record) = totp.as_mut() {
        if record.account.is_empty() {
            record.account = name.clone();
        }
    }
    let websites = if url.trim().is_empty() {
        Vec::new()
    } else {
        vec![url.trim().to_string()]
    };
    let entry = Entry {
        id: String::new(),
        kind: EntryKind::Login,
        name,
        username,
        password,
        websites,
        app: String::new(),
        totp,
        recovery_codes: Vec::new(),
        notes: cell(row, columns.notes),
        custom_fields: Vec::new(),
        attachments: Vec::new(),
        tags: Vec::new(),
        favorite: false,
        created_at: 0,
        updated_at: 0,
    };
    entry.validate().ok()?;
    Some(entry)
}

fn cell(row: &[String], index: Option<usize>) -> String {
    index
        .and_then(|index| row.get(index))
        .cloned()
        .unwrap_or_default()
}

fn show_headers(header: &[String]) -> Vec<ImportColumn> {
    header
        .iter()
        .take(64)
        .enumerate()
        .map(|(index, cell)| {
            let trimmed = cell.trim();
            let name = if trimmed.is_empty() {
                format!("Column {}", index + 1)
            } else {
                trimmed.chars().take(80).collect()
            };
            ImportColumn {
                index: index as u32,
                name,
            }
        })
        .collect()
}

fn recognize(header: &[String]) -> Option<Source> {
    let names: Vec<String> = header
        .iter()
        .map(|cell| cell.trim().to_ascii_lowercase())
        .collect();
    let has = |name: &str| names.iter().any(|cell| cell == name);
    if has("title") && has("url") && has("username") && has("password") {
        Some(Source::Apple)
    } else if has("name") && has("url") && has("username") && has("password") {
        Some(Source::Chrome)
    } else if has("url") && has("username") && has("password") {
        Some(Source::Firefox)
    } else {
        None
    }
}

fn table(bytes: &[u8]) -> Result<(Vec<String>, Vec<Vec<String>>), ImportRejected> {
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(ImportRejected);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportRejected)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut table = split_csv(text).ok_or(ImportRejected)?;
    if table.is_empty() {
        return Err(ImportRejected);
    }
    let header = table.remove(0);
    Ok((header, table))
}

fn bare_totp(secret: &str) -> Option<TotpRecord> {
    let secret = secret.trim();
    if secret.is_empty() {
        return None;
    }
    if secret.starts_with("otpauth://") {
        return totp_record(secret);
    }
    let params = totp_from_base32(secret, TotpAlgorithm::Sha1, 6, 30).ok()?;
    let normalized = crate::totp::normalize_totp_secret(secret).ok()?;
    Some(TotpRecord {
        secret: normalized,
        algorithm: params.algorithm,
        digits: params.digits,
        period: params.period,
        issuer: None,
        account: String::new(),
    })
}

fn site_name(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    host.rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(host)
        .trim()
        .to_string()
}

fn totp_record(url: &str) -> Option<TotpRecord> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let params = totp_from_otpauth(url).ok()?;
    Some(TotpRecord {
        secret: BASE32_NOPAD.encode(params.secret.expose_secret()),
        algorithm: params.algorithm,
        digits: params.digits,
        period: params.period,
        issuer: params.issuer,
        account: params.account,
    })
}

/// RFC 4180 records. Quotes wrap commas, quotes, and line breaks.
fn split_csv(text: &str) -> Option<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        if quoted {
            if character == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(character);
            }
            continue;
        }
        match character {
            '"' if field.is_empty() => quoted = true,
            ',' => row.push(std::mem::take(&mut field)),
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            '\r' => {}
            _ => field.push(character),
        }
    }
    if quoted {
        return None;
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    if rows.is_empty() {
        None
    } else {
        Some(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready(bytes: &[u8]) -> ParsedImport {
        match load_login_csv(bytes).expect("csv") {
            CsvLoad::Ready(parsed) => parsed,
            CsvLoad::Headers(_) => panic!("expected a browser export"),
        }
    }

    #[test]
    fn chrome_firefox_and_apple_exports_map_onto_logins() {
        let chrome = ready(
            b"name,url,username,password\nExample,https://example.com/login,ada,import-secret-value\n",
        );
        assert_eq!(chrome.source, "Chrome, Edge, or Brave");
        assert_eq!(chrome.entries[0].name, "Example");
        assert_eq!(
            chrome.entries[0].websites,
            vec!["https://example.com/login"]
        );
        assert_eq!(chrome.entries[0].password, "import-secret-value");

        let firefox = ready(
            b"\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://mail.example/inbox\",\"ada\",\"p,ass\"\n",
        );
        assert_eq!(firefox.source, "Firefox");
        assert_eq!(firefox.entries[0].name, "mail.example");
        assert_eq!(firefox.entries[0].password, "p,ass");

        let apple = ready(
            b"Title,URL,Username,Password,Notes,OTPAuth\nBank,https://bank.example,ada,import-secret-value,door code,otpauth://totp/Bank:ada?secret=JBSWY3DPEHPK3PXP&issuer=Bank\n,,,\n",
        );
        assert_eq!(apple.source, "Safari or Mac Passwords");
        assert_eq!(apple.entries.len(), 1);
        assert_eq!(apple.entries[0].notes, "door code");
        let totp = apple.entries[0].totp.as_ref().expect("totp");
        assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(totp.account, "ada");
        let preview = serde_json::to_string(&apple.preview()).expect("preview");
        assert!(!preview.contains("import-secret-value"));
        assert!(!preview.contains("JBSWY3DPEHPK3PXP"));
        assert!(!preview.contains("door code"));
    }

    #[test]
    fn a_quoted_password_keeps_quotes_and_an_unknown_header_is_refused() {
        let parsed = ready(b"url,username,password\nhttps://example.com,ada,\"say \"\"hi\"\"\"\n");
        assert_eq!(parsed.entries[0].password, "say \"hi\"");
        assert!(matches!(
            load_login_csv(b"foo,bar\n1,2\n").expect("headers"),
            CsvLoad::Headers(_)
        ));
        match load_login_csv(b"Site,User,Secret,Code\nhttps://example.com,ada,import-secret-value,JBSWY3DPEHPK3PXP\n")
            .expect("headers")
        {
            CsvLoad::Headers(headers) => {
                assert_eq!(headers[0].name, "Site");
                assert_eq!(headers[3].index, 3);
            }
            CsvLoad::Ready(_) => panic!("this header is not a browser export"),
        }
        let mapped = parse_mapped_csv(
            b"Site,User,Secret,Code\nhttps://example.com,ada,import-secret-value,JBSWY3DPEHPK3PXP\n",
            &ImportMapping {
                url: Some(0),
                username: Some(1),
                password: Some(2),
                totp: Some(3),
                ..ImportMapping::default()
            },
        )
        .expect("mapped");
        assert_eq!(mapped.entries[0].password, "import-secret-value");
        assert_eq!(
            mapped.entries[0].totp.as_ref().expect("totp").secret,
            "JBSWY3DPEHPK3PXP"
        );
        let shown = serde_json::to_string(&mapped.preview()).expect("preview");
        assert!(!shown.contains("import-secret-value"));
        assert!(!shown.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(ready(b"url,username,password\n,,\n").entries.len(), 0);
    }
}
