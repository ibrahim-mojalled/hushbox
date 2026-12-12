//! Commands the UI can call.
//!
//! Every command except [`unlock`] and [`create_vault`] starts with
//! [`Session::ensure_unlocked`]. Paths come from [`Locations`], never from a
//! string the page invented. [`Locations`] is only asked after the lock check.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::ExposeSecret;

use crate::crypto::{generate_key_file, KdfParams, KEY_FILE_MAX_LEN};
use crate::generator::{PassphraseOptions, PasswordOptions};
pub use crate::import_logins::{ImportMapping, ImportPreview, ImportResult};
use crate::model::{AttachmentRef, Entry, EntrySummary, EntryView, SecretField};
use crate::session::{CommandError, Generated, Session};
use crate::totp::TotpCode;
use crate::vault::BackupStatus;

/// Names of every command, and whether it requires an unlocked session.
pub const COMMANDS: &[(&str, bool)] = &[
    ("unlock", false),
    ("create_vault", false),
    ("lock_vault", true),
    ("list_entries", true),
    ("search_entries", true),
    ("read_entry", true),
    ("reveal_field", true),
    ("copy_field", true),
    ("copy_text", true),
    ("save_entry", true),
    ("delete_entry", true),
    ("import_attachment", true),
    ("begin_import_logins", true),
    ("map_import_logins", true),
    ("commit_import_logins", true),
    ("cancel_import_logins", true),
    ("export_attachment", true),
    ("remove_attachment", true),
    ("generate_password", true),
    ("generate_passphrase", true),
    ("entry_totp", true),
    ("change_password", true),
    ("begin_rotate_password", true),
    ("commit_rotate_password", true),
    ("begin_regenerate_recovery", true),
    ("commit_regenerate_recovery", true),
    ("begin_rotate_recovery", true),
    ("commit_rotate_recovery", true),
    ("delete_old_backups", true),
    ("export_vault", true),
    ("note_activity", true),
    ("set_lock_policy", true),
    ("backup_status", true),
    ("set_backup_policy", true),
    ("choose_backup_directory", true),
    ("clear_backup_directory", true),
    ("dismiss_backup_notice", true),
    ("security_status", false),
    ("eula_accepted", false),
    ("accept_eula", false),
    ("license_text", false),
    ("third_party_notices", false),
];

/// Hushbox files use this extension, without the leading dot.
///
/// Dialogs offer it as the default. Opening a file does not check it.
pub const VAULT_EXTENSION: &str = "hushbox";

/// File dialogs. The webview does not pass paths in.
pub trait Locations {
    /// Choose an existing vault file.
    fn pick_vault(&mut self) -> Result<PathBuf, CommandError>;
    /// Choose an existing key file.
    fn pick_key_file(&mut self) -> Result<PathBuf, CommandError>;
    /// Choose where to write a new key file.
    ///
    /// The default asks for an export path. The shell overrides this so the
    /// dialog is a save dialog with a suggested file name.
    fn pick_key_file_save(&mut self) -> Result<PathBuf, CommandError> {
        self.pick_export()
    }
    /// Choose a file to attach.
    fn pick_import(&mut self) -> Result<PathBuf, CommandError>;
    /// Choose where to write an attachment export.
    fn pick_export(&mut self) -> Result<PathBuf, CommandError>;
    /// Choose a folder for backup copies.
    fn pick_folder(&mut self) -> Result<PathBuf, CommandError> {
        Err(CommandError::Rejected)
    }
    /// Choose where to write a vault file.
    ///
    /// The default asks for an export path. The shell overrides this so the
    /// dialog offers the [`.hushbox`](VAULT_EXTENSION) extension.
    fn pick_vault_save(&mut self) -> Result<PathBuf, CommandError> {
        self.pick_export()
    }
}

/// A dialog that fails. Locked commands must return before using it.
#[cfg(test)]
struct RefusingDialog;

#[cfg(test)]
impl Locations for RefusingDialog {
    fn pick_vault(&mut self) -> Result<PathBuf, CommandError> {
        Err(CommandError::Rejected)
    }
    fn pick_key_file(&mut self) -> Result<PathBuf, CommandError> {
        Err(CommandError::Rejected)
    }
    fn pick_import(&mut self) -> Result<PathBuf, CommandError> {
        Err(CommandError::Rejected)
    }
    fn pick_export(&mut self) -> Result<PathBuf, CommandError> {
        Err(CommandError::Rejected)
    }
}

/// Open a vault. The password is typed by the user; the paths come from `locations`.
///
/// # Errors
///
/// Returns [`CommandError::UnlockFailed`] for a wrong password, a wrong key file,
/// or a damaged header.
pub fn unlock(
    session: &mut Session,
    locations: &mut dyn Locations,
    password: &[u8],
    key_file: bool,
    recovery: Option<&str>,
) -> Result<(), CommandError> {
    let path = locations.pick_vault()?;
    if let Some(recovery) = recovery {
        return session.unlock_with_recovery(&path, recovery);
    }
    let key = read_key_file(locations, key_file)?;
    session.unlock(&path, password, key.as_deref())
}

/// Create a vault. The recovery key is returned once.
///
/// # Errors
///
/// Returns [`CommandError::Rejected`] when the password is refused.
pub fn create_vault(
    session: &mut Session,
    locations: &mut dyn Locations,
    password: &[u8],
    use_key_file: bool,
    params: &KdfParams,
) -> Result<String, CommandError> {
    let (path, key) = choose_new_vault(locations, use_key_file)?;
    let params = params.with_key_file(use_key_file);
    session.create_vault(&path, password, key.as_deref(), &params)
}

/// Ask for the new vault path and, when requested, write a new key file.
///
/// Call this before locking the session. The dialogs block until the user
/// answers, and the window thread must stay free to paint them.
///
/// # Errors
///
/// Returns [`CommandError::Rejected`] when the chosen vault file already exists
/// or the key file cannot be created.
pub fn choose_new_vault(
    locations: &mut dyn Locations,
    use_key_file: bool,
) -> Result<(PathBuf, Option<Vec<u8>>), CommandError> {
    let path = locations.pick_vault_save()?;
    if path.exists() {
        return Err(CommandError::Rejected);
    }
    let key = if use_key_file {
        let key_path = locations.pick_key_file_save()?;
        let generated = generate_key_file().map_err(|_| CommandError::Unavailable)?;
        write_new_file(&key_path, generated.expose_secret())?;
        Some(generated.expose_secret().to_vec())
    } else {
        None
    };
    Ok((path, key))
}

/// Lock the open vault.
pub fn lock_vault(session: &mut Session) -> Result<(), CommandError> {
    session.ensure_unlocked()?;
    session.lock_vault()
}

/// List entry summaries.
pub fn list_entries(session: &mut Session) -> Result<Vec<EntrySummary>, CommandError> {
    session.list_entries()
}

/// Search entries.
pub fn search_entries(
    session: &mut Session,
    query: &str,
) -> Result<Vec<EntrySummary>, CommandError> {
    session.search_entries(query)
}

/// Read one entry with secrets removed.
pub fn read_entry(session: &mut Session, id: &str) -> Result<EntryView, CommandError> {
    session.read_entry(id)
}

/// Reveal one field.
pub fn reveal_field(
    session: &mut Session,
    id: &str,
    field: &SecretField,
) -> Result<String, CommandError> {
    session.reveal_field(id, field)
}

/// Copy one field onto the clipboard.
pub fn copy_field(
    session: &mut Session,
    id: &str,
    field: &SecretField,
) -> Result<(), CommandError> {
    session.copy_field(id, field)
}

/// Copy text the page already has. The clipboard write stays in Rust.
pub fn copy_text(session: &mut Session, text: &str) -> Result<(), CommandError> {
    session.copy_text(text)
}

/// Save an entry.
pub fn save_entry(session: &mut Session, entry: Entry) -> Result<String, CommandError> {
    session.save_entry(entry)
}

/// Delete an entry.
pub fn delete_entry(session: &mut Session, id: &str) -> Result<(), CommandError> {
    session.delete_entry(id)
}

/// Choose a password CSV and return counts. The path stays in the session.
pub fn begin_import_logins(
    session: &mut Session,
    locations: &mut dyn Locations,
) -> Result<ImportPreview, CommandError> {
    session.ensure_unlocked()?;
    let path = locations.pick_import()?;
    session.stage_import(&path)
}

/// Apply the user's column assignment. The preview has counts only.
pub fn map_import_logins(
    session: &mut Session,
    mapping: ImportMapping,
) -> Result<ImportPreview, CommandError> {
    session.map_import(mapping)
}

/// Save the CSV chosen by [`begin_import_logins`].
pub fn commit_import_logins(session: &mut Session) -> Result<ImportResult, CommandError> {
    session.commit_import()
}

/// Drop the CSV chosen by [`begin_import_logins`] without writing entries.
pub fn cancel_import_logins(session: &mut Session) -> Result<(), CommandError> {
    session.cancel_import()
}

/// Attach a file chosen by a dialog.
pub fn import_attachment(
    session: &mut Session,
    locations: &mut dyn Locations,
    entry_id: &str,
) -> Result<AttachmentRef, CommandError> {
    session.ensure_unlocked()?;
    let path = locations.pick_import()?;
    session.import_attachment(entry_id, &path)
}

/// Write an attachment to a dialog-chosen path.
pub fn export_attachment(
    session: &mut Session,
    locations: &mut dyn Locations,
    blob_id: &str,
) -> Result<(), CommandError> {
    session.ensure_unlocked()?;
    let path = locations.pick_export()?;
    session.export_attachment(blob_id, &path)
}

/// Remove an attachment.
pub fn remove_attachment(
    session: &mut Session,
    entry_id: &str,
    blob_id: &str,
) -> Result<(), CommandError> {
    session.remove_attachment(entry_id, blob_id)
}

/// Generate a password.
pub fn generate_password(
    session: &mut Session,
    options: &PasswordOptions,
) -> Result<Generated, CommandError> {
    session.generate_password(options)
}

/// Generate a passphrase, including its entropy.
pub fn generate_passphrase(
    session: &mut Session,
    options: &PassphraseOptions,
) -> Result<Generated, CommandError> {
    session.generate_passphrase(options)
}

/// Current TOTP code for an entry.
pub fn entry_totp(
    session: &mut Session,
    id: &str,
    unix_time: u64,
) -> Result<TotpCode, CommandError> {
    session.entry_totp(id, unix_time)
}

/// Change the master password.
pub fn change_password(
    session: &mut Session,
    current: &[u8],
    key_file: Option<&[u8]>,
    new_password: &[u8],
) -> Result<(), CommandError> {
    session.change_password(current, key_file, new_password)
}

/// Generate a recovery key for a password change and data-key rotation.
///
/// The vault file is not written.
pub fn begin_rotate_password(
    session: &mut Session,
    current: &[u8],
    key_file: Option<&[u8]>,
    new_password: &[u8],
) -> Result<String, CommandError> {
    session.begin_rotate_password(current, key_file, new_password)
}

/// Change the password and rotate after the last group matches.
pub fn commit_rotate_password(session: &mut Session, last_group: &str) -> Result<(), CommandError> {
    session.commit_rotate_password(last_group)
}

/// Generate a replacement recovery key. The vault file is not written.
pub fn begin_regenerate_recovery(session: &mut Session) -> Result<String, CommandError> {
    session.begin_regenerate_recovery()
}

/// Write the new recovery wrap after the last group matches.
pub fn commit_regenerate_recovery(
    session: &mut Session,
    last_group: &str,
) -> Result<(), CommandError> {
    session.commit_regenerate_recovery(last_group)
}

/// Generate a recovery key for rotation. The vault file is not written.
pub fn begin_rotate_recovery(
    session: &mut Session,
    current: &[u8],
    key_file: Option<&[u8]>,
) -> Result<String, CommandError> {
    session.begin_rotate_recovery(current, key_file)
}

/// Write the rotation after the last group of the new recovery key matches.
pub fn commit_rotate_recovery(session: &mut Session, last_group: &str) -> Result<(), CommandError> {
    session.commit_rotate_recovery(last_group)
}

/// Delete snapshots from before the last rotation.
pub fn delete_old_backups(session: &mut Session) -> Result<usize, CommandError> {
    session.delete_old_backups()
}

/// Export to a dialog-chosen path under a new data key.
pub fn export_vault(
    session: &mut Session,
    locations: &mut dyn Locations,
    password: &[u8],
    params: &KdfParams,
) -> Result<String, CommandError> {
    session.ensure_unlocked()?;
    let path = locations.pick_vault_save()?;
    session.export_vault(&path, password, params)
}

/// Reset the inactivity timer.
pub fn note_activity(session: &mut Session) -> Result<(), CommandError> {
    session.note_activity()
}

/// Backup settings for the open vault. The folder is included when one was chosen.
pub fn backup_status(session: &mut Session) -> Result<BackupStatus, CommandError> {
    session.backup_status()
}

/// Change whether copies are written and how many are kept.
///
/// # Errors
///
/// Returns [`CommandError::Rejected`] when a count is refused.
pub fn set_backup_policy(
    session: &mut Session,
    enabled: bool,
    rolling_count: u32,
    daily_count: u32,
) -> Result<BackupStatus, CommandError> {
    session.set_backup_policy(enabled, rolling_count, daily_count)
}

/// Ask for a backup folder and store it. The page does not send the path.
///
/// # Errors
///
/// Returns [`CommandError::Locked`] when the vault is locked, and
/// [`CommandError::Rejected`] when the dialog is cancelled or the folder cannot be used.
pub fn choose_backup_directory(
    session: &mut Session,
    locations: &mut dyn Locations,
) -> Result<BackupStatus, CommandError> {
    session.ensure_unlocked()?;
    let path = locations.pick_folder()?;
    session.set_backup_directory(&path)
}

/// Put later copies beside the vault file.
pub fn clear_backup_directory(session: &mut Session) -> Result<BackupStatus, CommandError> {
    session.clear_backup_directory()
}

/// Hide the backups-off notice until backups are turned on again.
pub fn dismiss_backup_notice(session: &mut Session) -> Result<BackupStatus, CommandError> {
    session.dismiss_backup_notice()
}

/// Change auto-lock settings.
pub fn set_lock_policy(
    session: &mut Session,
    timeout: Duration,
    lock_on_minimize: bool,
) -> Result<LockSettings, CommandError> {
    session.set_lock_policy(timeout, lock_on_minimize)?;
    Ok(LockSettings {
        timeout_secs: session.policy().timeout.as_secs(),
        lock_on_minimize: session.policy().lock_on_minimize,
    })
}

/// Auto-lock settings the UI may show. There are no secrets here.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LockSettings {
    /// Inactivity timeout in seconds. Zero disables it.
    pub timeout_secs: u64,
    /// Whether minimizing the window locks the vault.
    pub lock_on_minimize: bool,
}

/// Version, build commit, and the protections active in this process.
///
/// This does not open a vault and does not write to the clipboard.
#[must_use]
pub fn security_status(version: &str) -> crate::SecurityStatus {
    crate::security_status(version)
}

/// Read the key file from a dialog when the vault requires one.
///
/// # Errors
///
/// Returns [`CommandError::Rejected`] when the file is larger than 1 MiB.
pub fn load_key_file(
    locations: &mut dyn Locations,
    needed: bool,
) -> Result<Option<Vec<u8>>, CommandError> {
    read_key_file(locations, needed)
}

fn read_key_file(
    locations: &mut dyn Locations,
    needed: bool,
) -> Result<Option<Vec<u8>>, CommandError> {
    if !needed {
        return Ok(None);
    }
    let path = locations.pick_key_file()?;
    Ok(Some(read_limited(&path, KEY_FILE_MAX_LEN)?))
}

fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, CommandError> {
    let meta = fs::metadata(path).map_err(|_| CommandError::Unavailable)?;
    if meta.len() > max as u64 {
        return Err(CommandError::Rejected);
    }
    fs::read(path).map_err(|_| CommandError::Unavailable)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    if path.exists() {
        return Err(CommandError::Rejected);
    }
    fs::write(path, bytes).map_err(|_| CommandError::Unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Call one locked command with empty arguments.
///
/// Dialogs are refusing. A command that forgets the lock check and asks for a
/// path returns [`CommandError::Rejected`] instead of [`CommandError::Locked`].
#[cfg(test)]
fn call_locked(name: &str, session: &mut Session) -> Result<(), CommandError> {
    let mut dialogs = RefusingDialog;
    match name {
        "lock_vault" => lock_vault(session),
        "list_entries" => list_entries(session).map(|_| ()),
        "search_entries" => search_entries(session, "query").map(|_| ()),
        "read_entry" => read_entry(session, "ab").map(|_| ()),
        "reveal_field" => reveal_field(session, "ab", &SecretField::Password).map(|_| ()),
        "copy_field" => copy_field(session, "ab", &SecretField::Password),
        "copy_text" => copy_text(session, "secret"),
        "save_entry" => save_entry(session, empty_entry()).map(|_| ()),
        "delete_entry" => delete_entry(session, "ab"),
        "import_attachment" => import_attachment(session, &mut dialogs, "ab").map(|_| ()),
        "begin_import_logins" => begin_import_logins(session, &mut dialogs).map(|_| ()),
        "map_import_logins" => map_import_logins(session, ImportMapping::default()).map(|_| ()),
        "commit_import_logins" => commit_import_logins(session).map(|_| ()),
        "cancel_import_logins" => cancel_import_logins(session),
        "export_attachment" => export_attachment(session, &mut dialogs, "ab"),
        "remove_attachment" => remove_attachment(session, "ab", "cd"),
        "generate_password" => generate_password(session, &PasswordOptions::default()).map(|_| ()),
        "generate_passphrase" => {
            generate_passphrase(session, &PassphraseOptions::default()).map(|_| ())
        }
        "entry_totp" => entry_totp(session, "ab", 0).map(|_| ()),
        "change_password" => change_password(session, b"current", None, b"new-password-value"),
        "begin_rotate_password" => {
            begin_rotate_password(session, b"current", None, b"new-password-value").map(|_| ())
        }
        "commit_rotate_password" => commit_rotate_password(session, "AAAA"),
        "begin_regenerate_recovery" => begin_regenerate_recovery(session).map(|_| ()),
        "commit_regenerate_recovery" => commit_regenerate_recovery(session, "AAAA"),
        "begin_rotate_recovery" => begin_rotate_recovery(session, b"current", None).map(|_| ()),
        "commit_rotate_recovery" => commit_rotate_recovery(session, "AAAA"),
        "delete_old_backups" => delete_old_backups(session).map(|_| ()),
        "export_vault" => export_vault(
            session,
            &mut dialogs,
            b"export-password",
            &KdfParams::production(),
        )
        .map(|_| ()),
        "note_activity" => note_activity(session),
        "set_lock_policy" => set_lock_policy(session, Duration::from_secs(60), false).map(|_| ()),
        "backup_status" => backup_status(session).map(|_| ()),
        "set_backup_policy" => set_backup_policy(session, true, 5, 7).map(|_| ()),
        "choose_backup_directory" => choose_backup_directory(session, &mut dialogs).map(|_| ()),
        "clear_backup_directory" => clear_backup_directory(session).map(|_| ()),
        "dismiss_backup_notice" => dismiss_backup_notice(session).map(|_| ()),
        _ => panic!("no locked call for {name}"),
    }
}

#[cfg(test)]
fn empty_entry() -> Entry {
    Entry {
        id: String::new(),
        kind: crate::model::EntryKind::Note,
        name: "Name".to_string(),
        username: String::new(),
        password: String::new(),
        websites: Vec::new(),
        app: String::new(),
        totp: None,
        recovery_codes: Vec::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
        attachments: Vec::new(),
        tags: Vec::new(),
        favorite: false,
        created_at: 0,
        updated_at: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::model::json_has_key;
    use crate::platform::{
        history_exclusion, navigation_allowed, os_event_should_lock, HistoryExclusion,
        MemoryClipboard,
    };
    use crate::session::Session;
    use secrecy::ExposeSecret;
    use std::time::{Duration, Instant, SystemTime};

    fn params() -> Option<KdfParams> {
        let params = KdfParams::for_tests();
        params.validate().ok()?;
        Some(params)
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let mut name = std::env::temp_dir();
            let nonce = crate::crypto::random_key().expect("nonce");
            let mut dir_name = String::from("vault-cmd-");
            for byte in nonce.expose_secret() {
                dir_name.push_str(&format!("{byte:02x}"));
            }
            name.push(dir_name);
            fs::create_dir(&name).expect("dir");
            Self(name)
        }
        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct FixedDialog {
        vault: PathBuf,
        key: PathBuf,
        export: PathBuf,
    }
    impl Locations for FixedDialog {
        fn pick_vault(&mut self) -> Result<PathBuf, CommandError> {
            Ok(self.vault.clone())
        }
        fn pick_key_file(&mut self) -> Result<PathBuf, CommandError> {
            Ok(self.key.clone())
        }
        fn pick_key_file_save(&mut self) -> Result<PathBuf, CommandError> {
            Ok(self.key.clone())
        }
        fn pick_import(&mut self) -> Result<PathBuf, CommandError> {
            Ok(self.vault.clone())
        }
        fn pick_export(&mut self) -> Result<PathBuf, CommandError> {
            Ok(self.export.clone())
        }
    }

    #[test]
    fn dialog_commands_create_and_open_without_taking_a_path_string() {
        let Some(params) = params() else {
            return;
        };
        let params = params.with_key_file(true);
        let dir = Dir::new();
        let mut dialogs = FixedDialog {
            vault: dir.join("vault.db"),
            key: dir.join("key.bin"),
            export: dir.join("vault.db"),
        };
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        let recovery = create_vault(
            &mut session,
            &mut dialogs,
            b"correct-password",
            true,
            &params,
        )
        .expect("create");
        session.lock_vault().expect("lock");
        dialogs.export = dir.join("unused.db");
        unlock(&mut session, &mut dialogs, b"correct-password", true, None).expect("password");
        session.lock_vault().expect("lock again");
        unlock(&mut session, &mut dialogs, b"", false, Some(&recovery)).expect("recovery");
        assert!(session.is_unlocked());
    }

    #[test]
    fn create_vault_uses_the_key_file_when_the_checkbox_is_set() {
        let Some(params) = params() else {
            return;
        };
        let dir = Dir::new();
        let vault = dir.join("vault.db");
        let mut dialogs = FixedDialog {
            vault: vault.clone(),
            key: dir.join("key.bin"),
            export: vault.clone(),
        };
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        create_vault(
            &mut session,
            &mut dialogs,
            b"correct-password",
            true,
            &params,
        )
        .expect("create");
        session.lock_vault().expect("lock");
        let missing = session
            .unlock(&vault, b"correct-password", None)
            .expect_err("password alone");
        assert_eq!(missing, CommandError::UnlockFailed);
        unlock(&mut session, &mut dialogs, b"correct-password", true, None)
            .expect("password and key");
    }

    #[test]
    fn import_logins_saves_rows_and_the_preview_has_no_secret() {
        let Some(params) = params() else {
            return;
        };
        let dir = Dir::new();
        let csv = dir.join("logins.csv");
        fs::write(
            &csv,
            "name,url,username,password\nExample,https://example.com,ada,import-secret-value\n",
        )
        .expect("csv");
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        session
            .create_vault(&dir.join("vault.db"), b"correct-password", None, &params)
            .expect("create");
        let preview = session.stage_import(&csv).expect("stage");
        let text = serde_json::to_string(&preview).expect("preview");
        assert!(!text.contains("import-secret-value"));
        assert!(!text.contains("example.com"));
        assert_eq!(preview.accepted, 1);
        assert_eq!(session.commit_import().expect("commit").saved, 1);
        let entries = session.list_entries().expect("list");
        assert_eq!(entries[0].name, "Example");
        assert_eq!(
            session
                .reveal_field(&entries[0].id, &SecretField::Password)
                .expect("password"),
            "import-secret-value"
        );
        session.stage_import(&csv).expect("stage again");
        session.lock_vault().expect("lock");
        session
            .unlock(&dir.join("vault.db"), b"correct-password", None)
            .expect("unlock");
        assert_eq!(
            session
                .commit_import()
                .expect_err("staged path was cleared"),
            CommandError::Rejected
        );
    }

    #[test]
    fn create_vault_refuses_to_overwrite_an_existing_file() {
        let Some(params) = params() else {
            return;
        };
        let dir = Dir::new();
        let path = dir.join("vault.db");
        let mut dialogs = FixedDialog {
            vault: path.clone(),
            key: dir.join("key.bin"),
            export: path.clone(),
        };
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        create_vault(
            &mut session,
            &mut dialogs,
            b"correct-password",
            false,
            &params,
        )
        .expect("create");
        session.lock_vault().expect("lock");
        let error = create_vault(
            &mut session,
            &mut dialogs,
            b"another-password",
            false,
            &params,
        )
        .expect_err("overwrite");
        assert_eq!(error, CommandError::Rejected);
        unlock(&mut session, &mut dialogs, b"correct-password", false, None)
            .expect("original vault still opens");
    }

    #[test]
    fn every_locked_command_returns_the_same_error() {
        let shell = include_str!("../../vault-app/src-tauri/src/main.rs");
        let build = include_str!("../../vault-app/src-tauri/build.rs");
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        assert!(!session.is_unlocked());
        for (name, needs_unlock) in COMMANDS {
            assert!(
                shell.contains(&format!("fn {name}")),
                "{name} is missing from the desktop shell"
            );
            assert!(
                build.contains(&format!("\"{name}\"")),
                "{name} is missing from the Tauri permission list"
            );
            if !needs_unlock {
                continue;
            }
            let err = call_locked(name, &mut session).expect_err(name);
            assert_eq!(err, CommandError::Locked, "{name}");
            assert_eq!(err.to_string(), "Hushbox is locked");
        }
    }

    #[test]
    fn unlock_failures_are_identical_and_summaries_have_no_secrets() {
        let Some(mut params) = params() else {
            return;
        };
        params = params.with_key_file(true);
        let dir = Dir::new();
        let path = dir.join("vault.db");
        let key = generate_key_file().expect("key file");
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        session
            .create_vault(
                &path,
                b"correct-password",
                Some(key.expose_secret()),
                &params,
            )
            .expect("create");
        let mut entry = empty_entry();
        entry.name = "Mail".to_string();
        entry.username = "ada".to_string();
        entry.password = "super-secret-password".to_string();
        entry.notes = "private-note-text".to_string();
        entry.totp = Some(crate::model::TotpRecord {
            secret: "JBSWY3DPEHPK3PXP".to_string(),
            algorithm: crate::totp::TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: "ada".to_string(),
        });
        let id = session.save_entry(entry).expect("save");
        let summary = serde_json::to_value(session.list_entries().expect("list")).expect("json");
        let view = serde_json::to_value(session.read_entry(&id).expect("read")).expect("json");
        for value in [&summary, &view] {
            assert!(!json_has_key(
                value,
                &["password", "notes", "secret", "totp", "recovery_codes"]
            ));
            let text = value.to_string();
            assert!(!text.contains("super-secret-password"));
            assert!(!text.contains("private-note-text"));
            assert!(!text.contains("JBSWY3DPEHPK3PXP"));
        }
        assert_eq!(
            session
                .reveal_field(&id, &SecretField::Password)
                .expect("reveal"),
            "super-secret-password"
        );
        session.copy_field(&id, &SecretField::Notes).expect("copy");
        session.lock_vault().expect("lock");

        let wrong_password = session
            .unlock(&path, b"wrong-password-value", Some(key.expose_secret()))
            .expect_err("wrong password");
        let wrong_key = session
            .unlock(&path, b"correct-password", Some(&[0x11; 32]))
            .expect_err("wrong key file");
        tamper_header(&path);
        let tampered = session
            .unlock(&path, b"correct-password", Some(key.expose_secret()))
            .expect_err("tampered");
        assert_eq!(wrong_password, CommandError::UnlockFailed);
        assert_eq!(wrong_key, tampered);
        assert_eq!(wrong_password.to_string(), tampered.to_string());
        assert!(!tampered.to_string().contains("correct-password"));
        assert!(!tampered.to_string().contains("wrong"));
    }

    #[test]
    fn copy_clears_only_our_value_and_clock_jumps_lock() {
        let Some(params) = params() else {
            return;
        };
        let dir = Dir::new();
        let path = dir.join("vault.db");
        let clipboard = MemoryClipboard::default();
        let mut session = Session::new(Box::new(clipboard));
        session
            .create_vault(&path, b"correct-password", None, &params)
            .expect("create");
        let mut entry = empty_entry();
        entry.password = "copied-secret".to_string();
        let id = session.save_entry(entry).expect("save");
        session
            .copy_field(&id, &SecretField::Password)
            .expect("copy");
        session.lock_vault().expect("lock");
        session
            .unlock(&path, b"correct-password", None)
            .expect("unlock");
        let now = Instant::now();
        let wall = SystemTime::now();
        assert!(!session.poll_at(
            now + Duration::from_secs(10),
            wall + Duration::from_secs(10)
        ));
        assert!(session.is_unlocked());
        assert!(session.poll_at(
            now + Duration::from_secs(400),
            wall + Duration::from_secs(400)
        ));
        assert!(!session.is_unlocked());

        session
            .unlock(&path, b"correct-password", None)
            .expect("unlock again");
        let now = Instant::now();
        let wall = SystemTime::now();
        session.poll_at(now, wall);
        assert!(session.poll_at(
            now + Duration::from_secs(1),
            wall + Duration::from_secs(3600)
        ));
        assert!(!session.is_unlocked());

        session
            .unlock(&path, b"correct-password", None)
            .expect("unlock minimize");
        session.note_minimized();
        assert!(session.is_unlocked());
        session
            .set_lock_policy(Duration::from_secs(60), true)
            .expect("policy");
        session.note_minimized();
        assert!(!session.is_unlocked());

        session
            .unlock(&path, b"correct-password", None)
            .expect("unlock os");
        session.note_os_lock();
        assert!(!session.is_unlocked());
    }

    #[test]
    fn passphrase_result_includes_entropy_and_navigation_is_local() {
        let Some(params) = params() else {
            return;
        };
        let dir = Dir::new();
        let mut session = Session::new(Box::new(MemoryClipboard::default()));
        session
            .create_vault(&dir.join("vault.db"), b"correct-password", None, &params)
            .expect("create");
        let generated = session
            .generate_passphrase(&PassphraseOptions::default())
            .expect("passphrase");
        assert!(PassphraseOptions::default().words >= 6);
        assert!(generated.entropy_bits > 70.0);
        assert!(generated.value.contains('-'));
        assert_eq!(
            history_exclusion(),
            if cfg!(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos"
            )) {
                HistoryExclusion::Applied
            } else {
                HistoryExclusion::Unsupported
            }
        );
        assert!(navigation_allowed("tauri://localhost"));
        assert!(navigation_allowed("http://tauri.localhost/index.html"));
        assert!(!navigation_allowed("https://example.com"));
        assert!(!navigation_allowed("http://evil.example"));
        assert!(os_event_should_lock("Lock", None));
        assert!(os_event_should_lock("PrepareForSleep", Some(true)));
        assert!(!os_event_should_lock("PrepareForSleep", Some(false)));
        assert!(!os_event_should_lock("Unlock", None));
        assert!(os_event_should_lock("WTS_SESSION_LOCK", None));
        assert!(!os_event_should_lock("WTS_SESSION_UNLOCK", None));
        assert!(os_event_should_lock("PBT_APMSUSPEND", None));
        assert!(os_event_should_lock("com.apple.screenIsLocked", None));
        assert!(os_event_should_lock(
            "NSWorkspaceWillSleepNotification",
            None
        ));
        assert!(!os_event_should_lock("com.apple.screenIsUnlocked", None));
        let _ = crate::platform::content_protection_supported();
        let _ = crate::platform::disable_core_dumps_and_ptrace();
        let _ = crate::platform::SystemClipboard::open();
        let capability = include_str!("../../vault-app/src-tauri/capabilities/main.json");
        assert!(!capability.contains("dialog:"));
        assert!(!capability.contains("clipboard-manager:"));
        assert!(!capability.contains("fs:"));
        assert!(!capability.contains("shell:"));
        assert!(!capability.contains("http:"));
        assert!(!capability.contains("opener:"));
        let config = include_str!("../../vault-app/src-tauri/tauri.conf.json");
        assert!(config.contains("default-src 'self'"));
        assert!(config.contains("\"productName\": \"Hushbox\""));
        assert!(config.contains("\"mainBinaryName\": \"hushbox\""));
        assert!(config.contains("com.hushbox.vault"));
        assert!(config.contains("\"deb\""));
        assert!(config.contains("\"appimage\""));
        assert!(config.contains("\"nsis\""));
        assert!(config.contains("\"msi\""));
        assert!(config.contains("\"dmg\""));
        assert!(config.contains("\"offlineInstaller\""));
        assert!(config.contains("\"currentUser\""));
        assert!(config.contains("windows/hooks.nsh"));
        assert_eq!(VAULT_EXTENSION, "hushbox");
        let shell = include_str!("../../vault-app/src-tauri/src/main.rs");
        assert!(shell.contains(".title(\"Hushbox\")"));
        assert!(shell.contains("VAULT_EXTENSION"));
        let app_manifest = include_str!("../../vault-app/src-tauri/Cargo.toml");
        assert!(app_manifest
            .lines()
            .all(|line| { line.trim_start().starts_with('#') || !line.contains("devtools") }));
    }

    fn tamper_header(path: &Path) {
        let connection = rusqlite::Connection::open(path).expect("open");
        let mut wrapped: Vec<u8> = connection
            .query_row(
                "SELECT wrapped_data_key FROM header WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .expect("header");
        wrapped[0] ^= 0xff;
        connection
            .execute(
                "UPDATE header SET wrapped_data_key = ?1 WHERE id = 1",
                [wrapped],
            )
            .expect("tamper");
    }
}
