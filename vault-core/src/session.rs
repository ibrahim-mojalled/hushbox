//! The unlocked vault, the auto-lock clock, and the clipboard secret.
//!
//! Commands other than unlock and create call [`Session::ensure_unlocked`]
//! first. A locked session returns [`CommandError::Locked`] and nothing else.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::crypto::{encode_recovery_key, random_key, KdfParams, SecretKey};
use crate::generator::{
    generate_passphrase, generate_password, PassphraseOptions, PasswordOptions,
};
use crate::import_logins::{self, CsvLoad, ImportMapping, ImportPreview, ImportResult};
use crate::model::{AttachmentRef, Entry, EntrySummary, EntryView, ModelError, SecretField};
use crate::platform::SecretClipboard;
use crate::totp::{totp_code, totp_from_base32, TotpCode};
use crate::vault::{BackupStatus, Vault, VaultError, DEFAULT_BACKUP_COUNT, MAX_ATTACHMENT_BYTES};

/// How long an unlocked vault stays open with no activity.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Wall-clock movement beyond the monotonic clock by more than this locks the vault.
const WALL_JUMP_SLACK: Duration = Duration::from_secs(15);

/// One error for every command that runs while the vault is locked.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CommandError {
    /// The session has no unlocked vault.
    #[error("Hushbox is locked")]
    Locked,
    /// Wrong password, wrong key file, and a damaged header share this error.
    #[error("could not open this Hushbox")]
    UnlockFailed,
    /// The file could not be read or written. The path is not included.
    #[error("the Hushbox file could not be used")]
    Unavailable,
    /// Another process holds the file lock.
    #[error("this Hushbox is already open in another process")]
    InUse,
    /// The file is a future format.
    #[error("this file uses a format this version of Hushbox cannot open")]
    Version,
    /// The id is not in the vault.
    #[error("that item was not found")]
    NotFound,
    /// The request was refused. The message is the same for every cause.
    #[error("That didn't work. Check the values and try again.")]
    Rejected,
    /// The clipboard could not be changed.
    #[error("the clipboard could not be updated")]
    Clipboard,
    /// The last group of a new recovery key did not match.
    #[error("the last group does not match")]
    Confirmation,
}

/// Inactivity timeout and whether minimizing the window locks the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockPolicy {
    /// `Duration::ZERO` disables the inactivity timer. Suspend and session lock still apply.
    pub timeout: Duration,
    /// When set, minimizing the window locks the vault.
    pub lock_on_minimize: bool,
}

impl Default for LockPolicy {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_LOCK_TIMEOUT,
            lock_on_minimize: false,
        }
    }
}

/// A generated password or passphrase the UI is allowed to show, plus its entropy.
#[derive(Clone, PartialEq, serde::Serialize)]
pub struct Generated {
    /// The generated text.
    pub value: String,
    /// Estimated entropy, in bits.
    pub entropy_bits: f64,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Generated")
            .field("value", &"<redacted>")
            .field("entropy_bits", &self.entropy_bits)
            .finish()
    }
}

/// An unlocked vault, or a locked session when `vault` is absent.
pub struct Session {
    vault: Option<Vault>,
    policy: LockPolicy,
    activity: Instant,
    mark_mono: Instant,
    mark_wall: SystemTime,
    copied: Option<SecretString>,
    clipboard: Box<dyn SecretClipboard>,
    /// CSV chosen for import. Cleared on lock. The page never receives this path.
    import_path: Option<PathBuf>,
    /// Column assignment for a file that was not a browser export.
    import_mapping: Option<ImportMapping>,
}

impl Session {
    /// A locked session with the given clipboard.
    pub fn new(clipboard: Box<dyn SecretClipboard>) -> Self {
        let now = Instant::now();
        Self {
            vault: None,
            policy: LockPolicy::default(),
            activity: now,
            mark_mono: now,
            mark_wall: SystemTime::now(),
            copied: None,
            clipboard,
            import_path: None,
            import_mapping: None,
        }
    }

    /// Whether a data key is in memory.
    pub fn is_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    /// The current auto-lock policy. This contains no secrets.
    pub fn policy(&self) -> &LockPolicy {
        &self.policy
    }

    /// Lock if the inactivity timer or a wall-clock jump says so.
    ///
    /// Returns whether the call locked the vault.
    pub fn poll_at(&mut self, mono: Instant, wall: SystemTime) -> bool {
        if !self.should_lock(mono, wall) {
            if self.vault.is_some() {
                self.mark_mono = mono;
                self.mark_wall = wall;
            }
            return false;
        }
        self.lock_now();
        true
    }

    /// Check the clocks and report [`CommandError::Locked`] when no vault is open.
    ///
    /// A successful check counts as activity.
    pub fn ensure_unlocked(&mut self) -> Result<(), CommandError> {
        let _ = self.poll_at(Instant::now(), SystemTime::now());
        if self.vault.is_none() {
            return Err(CommandError::Locked);
        }
        self.touch(Instant::now(), SystemTime::now());
        Ok(())
    }

    /// Create a vault and leave it unlocked. Returns the recovery key, shown once.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the password or parameters are refused,
    /// and [`CommandError::Unavailable`] when the file cannot be created.
    pub fn create_vault(
        &mut self,
        path: &Path,
        password: &[u8],
        key_file: Option<&[u8]>,
        params: &KdfParams,
    ) -> Result<String, CommandError> {
        self.lock_now();
        let (vault, recovery) =
            Vault::create(path, password, key_file, params, DEFAULT_BACKUP_COUNT)
                .map_err(map_open_error)?;
        self.vault = Some(vault);
        self.touch(Instant::now(), SystemTime::now());
        Ok(encode_recovery_key(&recovery).expose_secret().to_string())
    }

    /// Open a vault with the master password.
    ///
    /// Wrong password, a wrong or missing key file, and a damaged header all
    /// return [`CommandError::UnlockFailed`].
    ///
    /// # Errors
    ///
    /// See [`CommandError::UnlockFailed`].
    pub fn unlock(
        &mut self,
        path: &Path,
        password: &[u8],
        key_file: Option<&[u8]>,
    ) -> Result<(), CommandError> {
        self.lock_now();
        let vault =
            Vault::open(path, password, key_file, DEFAULT_BACKUP_COUNT).map_err(map_open_error)?;
        self.vault = Some(vault);
        self.touch(Instant::now(), SystemTime::now());
        Ok(())
    }

    /// Open a vault with the recovery key. The key file is not used.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::UnlockFailed`] for a bad key or a damaged file.
    pub fn unlock_with_recovery(
        &mut self,
        path: &Path,
        recovery: &str,
    ) -> Result<(), CommandError> {
        self.lock_now();
        let vault = Vault::open_with_recovery(path, recovery, DEFAULT_BACKUP_COUNT)
            .map_err(map_open_error)?;
        self.vault = Some(vault);
        self.touch(Instant::now(), SystemTime::now());
        Ok(())
    }

    /// Lock the vault. Already-locked is [`CommandError::Locked`].
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is already locked.
    pub fn lock_vault(&mut self) -> Result<(), CommandError> {
        if self.vault.is_none() {
            return Err(CommandError::Locked);
        }
        self.lock_now();
        Ok(())
    }

    /// Entry summaries. Notes and secrets are not included.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn list_entries(&mut self) -> Result<Vec<EntrySummary>, CommandError> {
        self.ensure_unlocked()?;
        Ok(self
            .entries()?
            .into_iter()
            .map(|entry| entry.summary())
            .collect())
    }

    /// Search in Rust. The query may match notes, but notes are not returned.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn search_entries(&mut self, query: &str) -> Result<Vec<EntrySummary>, CommandError> {
        self.ensure_unlocked()?;
        let needle = query.to_lowercase();
        Ok(self
            .entries()?
            .into_iter()
            .filter(|entry| needle.is_empty() || entry_matches(entry, &needle))
            .map(|entry| entry.summary())
            .collect())
    }

    /// The open entry, with secrets removed.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the id is absent.
    pub fn read_entry(&mut self, id: &str) -> Result<EntryView, CommandError> {
        self.ensure_unlocked()?;
        Ok(self.entry(id)?.view())
    }

    /// One field of one entry.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the field is absent.
    pub fn reveal_field(&mut self, id: &str, field: &SecretField) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        self.entry(id)?.reveal(field).map_err(map_model)
    }

    /// Copy one field in Rust. The value is not returned.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Clipboard`] when the clipboard rejects the write.
    pub fn copy_field(&mut self, id: &str, field: &SecretField) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        let value = self.entry(id)?.reveal(field).map_err(map_model)?;
        self.clipboard
            .set_secret(&value)
            .map_err(|_| CommandError::Clipboard)?;
        self.copied = Some(SecretString::from(value));
        Ok(())
    }

    /// Copy text the UI already holds, such as a generated password.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked, and
    /// [`CommandError::Clipboard`] when the clipboard rejects the write.
    pub fn copy_text(&mut self, value: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.clipboard
            .set_secret(value)
            .map_err(|_| CommandError::Clipboard)?;
        self.copied = Some(SecretString::from(value.to_string()));
        Ok(())
    }

    /// Insert or replace an entry. Returns its id.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the entry has no name.
    pub fn save_entry(&mut self, mut entry: Entry) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        if entry.id.is_empty() {
            entry.id = new_id()?;
            let now = unix_now();
            entry.created_at = now;
            entry.updated_at = now;
        } else {
            if let Ok(existing) = self.entry(&entry.id) {
                entry.created_at = existing.created_at;
            }
            entry.updated_at = unix_now();
        }
        entry.validate().map_err(map_model)?;
        self.write_entry(&entry)?;
        Ok(entry.id)
    }

    /// Delete an entry and its blobs.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the id is absent.
    pub fn delete_entry(&mut self, id: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        let entry = self.entry(id)?;
        let vault = self.vault_mut()?;
        for attachment in &entry.attachments {
            if let Ok(blob_id) = parse_id(&attachment.blob_id) {
                let _ = vault.delete_blob(&blob_id);
            }
        }
        let id = parse_id(id)?;
        self.vault_mut()?.delete_entry(&id).map_err(map_vault)
    }

    /// Read a file chosen by the caller and attach it. The path is not stored.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the file is larger than 10 MiB.
    pub fn import_attachment(
        &mut self,
        entry_id: &str,
        path: &Path,
    ) -> Result<AttachmentRef, CommandError> {
        self.ensure_unlocked()?;
        let mut entry = self.entry(entry_id)?;
        let meta = fs::metadata(path).map_err(|_| CommandError::Unavailable)?;
        if meta.len() > MAX_ATTACHMENT_BYTES as u64 {
            return Err(CommandError::Rejected);
        }
        let bytes = fs::read(path).map_err(|_| CommandError::Unavailable)?;
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(CommandError::Rejected);
        }
        let blob_id = new_id()?;
        let raw_id = parse_id(&blob_id)?;
        self.vault_mut()?
            .put_blob(&raw_id, &bytes)
            .map_err(map_vault)?;
        let reference = AttachmentRef {
            blob_id,
            filename: path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("attachment")
                .to_string(),
            size: bytes.len() as u64,
            mime: mime_for(path),
        };
        entry.attachments.push(reference.clone());
        entry.updated_at = unix_now();
        self.write_entry(&entry)?;
        Ok(reference)
    }

    /// Write one attachment to a path the caller chose.
    ///
    /// The bytes are plaintext at that path. The UI must warn before calling this.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the blob is absent.
    pub fn export_attachment(&mut self, blob_id: &str, path: &Path) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        let id = parse_id(blob_id)?;
        let bytes = self.vault_mut()?.get_blob(&id).map_err(map_vault)?;
        write_private(path, bytes.expose_secret())
    }

    /// Remove an attachment from an entry and delete its blob.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the entry or blob is absent.
    pub fn remove_attachment(&mut self, entry_id: &str, blob_id: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        let mut entry = self.entry(entry_id)?;
        let before = entry.attachments.len();
        entry.attachments.retain(|item| item.blob_id != blob_id);
        if entry.attachments.len() == before {
            return Err(CommandError::NotFound);
        }
        let id = parse_id(blob_id)?;
        self.vault_mut()?.delete_blob(&id).map_err(map_vault)?;
        entry.updated_at = unix_now();
        self.write_entry(&entry)
    }

    /// Generate a password.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the options are refused.
    pub fn generate_password(
        &mut self,
        options: &PasswordOptions,
    ) -> Result<Generated, CommandError> {
        self.ensure_unlocked()?;
        let generated = generate_password(options).map_err(|_| CommandError::Rejected)?;
        Ok(Generated {
            value: generated.value.expose_secret().to_string(),
            entropy_bits: generated.entropy_bits,
        })
    }

    /// Generate a passphrase. The default is 6 words and includes entropy.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the options are refused.
    pub fn generate_passphrase(
        &mut self,
        options: &PassphraseOptions,
    ) -> Result<Generated, CommandError> {
        self.ensure_unlocked()?;
        let generated = generate_passphrase(options).map_err(|_| CommandError::Rejected)?;
        Ok(Generated {
            value: generated.value.expose_secret().to_string(),
            entropy_bits: generated.entropy_bits,
        })
    }

    /// The current TOTP code for an entry. The secret is not returned.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::NotFound`] when the entry has no TOTP secret.
    pub fn entry_totp(&mut self, id: &str, unix_time: u64) -> Result<TotpCode, CommandError> {
        self.ensure_unlocked()?;
        let entry = self.entry(id)?;
        let totp = entry.totp.as_ref().ok_or(CommandError::NotFound)?;
        let params = totp_from_base32(&totp.secret, totp.algorithm, totp.digits, totp.period)
            .map_err(|_| CommandError::Rejected)?;
        totp_code(&params, unix_time).map_err(|_| CommandError::Rejected)
    }

    /// Change the master password without rotating the data key.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::UnlockFailed`] when the current password is wrong.
    pub fn change_password(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
        new_password: &[u8],
    ) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .change_password(current, key_file, new_password)
            .map_err(map_open_error)
    }

    /// Generate a recovery key for a password change and data-key rotation.
    ///
    /// The vault file is not written.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::UnlockFailed`] when the current password is wrong
    /// or the new password is refused.
    pub fn begin_rotate_password(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
        new_password: &[u8],
    ) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        let recovery = self
            .vault_mut()?
            .begin_password_and_data_key_rotation(current, key_file, new_password)
            .map_err(map_open_error)?;
        Ok(recovery_text(&recovery))
    }

    /// After the last group matches, change the password and rotate the data key.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Confirmation`] when the last group does not match.
    /// Nothing is written in that case.
    pub fn commit_rotate_password(&mut self, last_group: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .commit_password_and_data_key_rotation(last_group)
            .map(|_| ())
            .map_err(map_open_error)
    }

    /// Generate a replacement recovery key. The vault file is not written.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn begin_regenerate_recovery(&mut self) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        let recovery = self
            .vault_mut()?
            .begin_recovery_key_replacement()
            .map_err(map_vault)?;
        Ok(recovery_text(&recovery))
    }

    /// Write the new recovery wrap after the last group matches.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Confirmation`] when the last group does not match.
    /// Nothing is written in that case.
    pub fn commit_regenerate_recovery(&mut self, last_group: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .commit_recovery_key_replacement(last_group)
            .map(|_| ())
            .map_err(map_open_error)
    }

    /// Generate a recovery key for rotation and return it. The vault file is not written.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::UnlockFailed`] when the current password is wrong.
    pub fn begin_rotate_recovery(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
    ) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        let recovery = self
            .vault_mut()?
            .begin_recovery_key_rotation(current, key_file)
            .map_err(map_open_error)?;
        Ok(recovery_text(&recovery))
    }

    /// After the last group matches, snapshot, rotate, and replace both wraps.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Confirmation`] when the last group does not match.
    /// Nothing is written in that case.
    pub fn commit_rotate_recovery(&mut self, last_group: &str) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .commit_recovery_key_rotation(last_group)
            .map(|_| ())
            .map_err(map_open_error)
    }

    /// Delete snapshots taken before the last data-key rotation.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when this session has not rotated the key.
    pub fn delete_old_backups(&mut self) -> Result<usize, CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .delete_backups_from_before_last_rotation()
            .map_err(map_vault)
    }

    /// Export under a new data key. The live key is not wrapped in the copy.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the destination exists.
    pub fn export_vault(
        &mut self,
        path: &Path,
        password: &[u8],
        params: &KdfParams,
    ) -> Result<String, CommandError> {
        self.ensure_unlocked()?;
        let recovery = self
            .vault_mut()?
            .export_encrypted(path, password, params)
            .map_err(map_vault)?;
        Ok(recovery_text(&recovery))
    }

    /// Record activity so the inactivity timer starts again.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn note_activity(&mut self) -> Result<(), CommandError> {
        self.ensure_unlocked()
    }

    /// Change the auto-lock policy.
    ///
    /// A timeout of zero disables the inactivity timer. Any other value must be
    /// from 30 seconds through 24 hours.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Rejected`] when the timeout is outside that range.
    pub fn set_lock_policy(
        &mut self,
        timeout: Duration,
        lock_on_minimize: bool,
    ) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        if !timeout.is_zero()
            && !(Duration::from_secs(30)..=Duration::from_secs(24 * 60 * 60)).contains(&timeout)
        {
            return Err(CommandError::Rejected);
        }
        self.policy = LockPolicy {
            timeout,
            lock_on_minimize,
        };
        Ok(())
    }

    /// Backup settings for the open vault. This contains no secrets.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn backup_status(&mut self) -> Result<BackupStatus, CommandError> {
        self.ensure_unlocked()?;
        Ok(self.vault_mut()?.backup_status())
    }

    /// Change whether copies are written and how many are kept.
    ///
    /// The folder is unchanged. Zero for one count turns that copy off.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked, and
    /// [`CommandError::Rejected`] when a count is refused.
    pub fn set_backup_policy(
        &mut self,
        enabled: bool,
        rolling_count: u32,
        daily_count: u32,
    ) -> Result<BackupStatus, CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .set_backup_policy(enabled, rolling_count, daily_count)
            .map_err(map_vault)?;
        Ok(self.vault_mut()?.backup_status())
    }

    /// Store a folder chosen by a dialog. Later copies are written there.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked, and
    /// [`CommandError::Rejected`] when the path is not a directory.
    pub fn set_backup_directory(&mut self, directory: &Path) -> Result<BackupStatus, CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .set_backup_directory(directory)
            .map_err(map_vault)?;
        Ok(self.vault_mut()?.backup_status())
    }

    /// Put later copies beside the vault file.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn clear_backup_directory(&mut self) -> Result<BackupStatus, CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .clear_backup_directory()
            .map_err(map_vault)?;
        Ok(self.vault_mut()?.backup_status())
    }

    /// Hide the backups-off notice until backups are turned on again.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn dismiss_backup_notice(&mut self) -> Result<BackupStatus, CommandError> {
        self.ensure_unlocked()?;
        self.vault_mut()?
            .dismiss_backup_notice()
            .map_err(map_vault)?;
        Ok(self.vault_mut()?.backup_status())
    }

    /// Lock because the window was minimized, when that option is on.
    pub fn note_minimized(&mut self) {
        if self.policy.lock_on_minimize {
            self.note_os_lock();
        }
    }

    /// Lock because the OS suspended or the session was locked.
    pub fn note_os_lock(&mut self) {
        if self.vault.is_some() {
            self.lock_now();
        }
    }

    fn lock_now(&mut self) {
        self.clear_clipboard_if_ours();
        self.import_path = None;
        self.import_mapping = None;
        self.vault = None;
    }

    /// Read a password CSV and remember its path until commit, cancel, or lock.
    ///
    /// The preview has counts only.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked,
    /// [`CommandError::Unavailable`] when the file cannot be read, and
    /// [`CommandError::Rejected`] when the file is too large or is not a
    /// recognized export.
    pub fn stage_import(&mut self, path: &Path) -> Result<ImportPreview, CommandError> {
        self.ensure_unlocked()?;
        self.import_path = None;
        self.import_mapping = None;
        let preview = match import_logins::read_login_csv(path)? {
            CsvLoad::Ready(parsed) => parsed.preview(),
            CsvLoad::Headers(headers) => ImportPreview {
                source: "This file".to_string(),
                accepted: 0,
                skipped: 0,
                needs_mapping: true,
                headers,
            },
        };
        self.import_path = Some(path.to_path_buf());
        Ok(preview)
    }

    /// Apply a column assignment and return counts. Nothing is written yet.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked, and
    /// [`CommandError::Rejected`] when nothing is staged or the assignment
    /// does not name a username or password column.
    pub fn map_import(&mut self, mapping: ImportMapping) -> Result<ImportPreview, CommandError> {
        self.ensure_unlocked()?;
        let Some(path) = self.import_path.clone() else {
            return Err(CommandError::Rejected);
        };
        let parsed = import_logins::read_mapped_csv(&path, &mapping)?;
        let preview = parsed.preview();
        self.import_mapping = Some(mapping);
        Ok(preview)
    }

    /// Save the staged CSV. The file is read again, then the path is forgotten.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked, and
    /// [`CommandError::Rejected`] when nothing is staged or the file is no
    /// longer a recognized export.
    pub fn commit_import(&mut self) -> Result<ImportResult, CommandError> {
        self.ensure_unlocked()?;
        let Some(path) = self.import_path.take() else {
            return Err(CommandError::Rejected);
        };
        let mapping = self.import_mapping.take();
        let parsed = if let Some(mapping) = mapping {
            import_logins::read_mapped_csv(&path, &mapping)?
        } else {
            match import_logins::read_login_csv(&path)? {
                CsvLoad::Ready(parsed) => parsed,
                CsvLoad::Headers(_) => return Err(CommandError::Rejected),
            }
        };
        let (entries, skipped, _) = parsed.into_entries();
        let mut saved = 0u32;
        for entry in entries {
            self.save_entry(entry)?;
            saved = saved.saturating_add(1);
        }
        Ok(ImportResult { saved, skipped })
    }

    /// Forget a staged CSV without writing entries.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Locked`] when the vault is locked.
    pub fn cancel_import(&mut self) -> Result<(), CommandError> {
        self.ensure_unlocked()?;
        self.import_path = None;
        self.import_mapping = None;
        Ok(())
    }

    fn clear_clipboard_if_ours(&mut self) {
        let Some(copied) = self.copied.take() else {
            return;
        };
        if let Ok(Some(current)) = self.clipboard.read() {
            if same_secret(&current, copied.expose_secret()) {
                let _ = self.clipboard.clear();
            }
        }
    }

    fn should_lock(&self, mono: Instant, wall: SystemTime) -> bool {
        let Some(_) = &self.vault else {
            return false;
        };
        let mono_delta = mono.saturating_duration_since(self.mark_mono);
        match wall.duration_since(self.mark_wall) {
            Ok(wall_delta) if wall_delta > mono_delta.saturating_add(WALL_JUMP_SLACK) => {
                return true
            }
            Err(_) => {
                let backward = self.mark_wall.duration_since(wall).unwrap_or_default();
                if backward > WALL_JUMP_SLACK {
                    return true;
                }
            }
            Ok(_) => {}
        }
        !self.policy.timeout.is_zero()
            && mono.saturating_duration_since(self.activity) >= self.policy.timeout
    }

    fn touch(&mut self, mono: Instant, wall: SystemTime) {
        self.activity = mono;
        self.mark_mono = mono;
        self.mark_wall = wall;
    }

    fn entries(&self) -> Result<Vec<Entry>, CommandError> {
        let vault = self.vault.as_ref().ok_or(CommandError::Locked)?;
        let mut entries = Vec::new();
        for id in vault.entry_ids().map_err(map_vault)? {
            entries.push(decode_entry(&vault.get_entry(&id).map_err(map_vault)?)?);
        }
        Ok(entries)
    }

    fn entry(&self, id: &str) -> Result<Entry, CommandError> {
        let raw = parse_id(id)?;
        let vault = self.vault.as_ref().ok_or(CommandError::Locked)?;
        decode_entry(&vault.get_entry(&raw).map_err(map_vault)?)
    }

    fn write_entry(&mut self, entry: &Entry) -> Result<(), CommandError> {
        let id = parse_id(&entry.id)?;
        let mut bytes = serde_json::to_vec(entry).map_err(|_| CommandError::Rejected)?;
        let result = self
            .vault_mut()?
            .put_entry(&id, &bytes, entry.updated_at)
            .map_err(map_vault);
        bytes.zeroize();
        result
    }

    fn vault_mut(&mut self) -> Result<&mut Vault, CommandError> {
        self.vault.as_mut().ok_or(CommandError::Locked)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.clear_clipboard_if_ours();
    }
}

fn decode_entry(bytes: &secrecy::SecretSlice<u8>) -> Result<Entry, CommandError> {
    serde_json::from_slice(bytes.expose_secret()).map_err(|_| CommandError::Rejected)
}

fn entry_matches(entry: &Entry, needle: &str) -> bool {
    let mut fields = vec![
        entry.name.clone(),
        entry.username.clone(),
        entry.app.clone(),
        entry.notes.clone(),
    ];
    fields.extend(entry.websites.iter().cloned());
    fields.extend(entry.tags.iter().cloned());
    fields
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
}

fn recovery_text(key: &SecretKey) -> String {
    encode_recovery_key(key).expose_secret().to_string()
}

fn same_secret(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.as_bytes().ct_eq(right.as_bytes()).unwrap_u8() == 1
}

fn new_id() -> Result<String, CommandError> {
    let key = random_key().map_err(|_| CommandError::Unavailable)?;
    Ok(encode_id(
        key.expose_secret()[..16].try_into().expect("16 bytes"),
    ))
}

fn encode_id(id: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in id {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn parse_id(text: &str) -> Result<[u8; 16], CommandError> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CommandError::Rejected);
    }
    let mut id = [0u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| CommandError::Rejected)?;
    }
    Ok(id)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn mime_for(path: &Path) -> String {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    if path.exists() {
        return Err(CommandError::Rejected);
    }
    let tmp = sibling(path, ".tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| CommandError::Unavailable)?;
        file.write_all(bytes)
            .map_err(|_| CommandError::Unavailable)?;
        file.sync_all().map_err(|_| CommandError::Unavailable)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|_| CommandError::Unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    crate::vault::sync_containing_dir(path).map_err(|_| CommandError::Unavailable)?;
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("export"))
        .to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

impl serde::Serialize for CommandError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

fn map_model(error: ModelError) -> CommandError {
    match error {
        ModelError::NotFound => CommandError::NotFound,
        ModelError::Invalid => CommandError::Rejected,
    }
}

fn map_vault(error: VaultError) -> CommandError {
    match error {
        VaultError::NotFound => CommandError::NotFound,
        VaultError::Locked => CommandError::InUse,
        VaultError::UnsupportedVersion => CommandError::Version,
        VaultError::Io(_) => CommandError::Unavailable,
        VaultError::Confirmation => CommandError::Confirmation,
        _ => CommandError::Rejected,
    }
}

/// Open failures that must be indistinguishable.
pub fn map_open_error(error: VaultError) -> CommandError {
    match error {
        VaultError::Locked => CommandError::InUse,
        VaultError::UnsupportedVersion => CommandError::Version,
        VaultError::Io(_) => CommandError::Unavailable,
        VaultError::NotFound
        | VaultError::AttachmentTooLarge
        | VaultError::AlreadyExists
        | VaultError::BackupCount
        | VaultError::BackupDirectory
        | VaultError::NoRotation
        | VaultError::NoPendingRotation => CommandError::Rejected,
        VaultError::Confirmation => CommandError::Confirmation,
        VaultError::Crypto(_) | VaultError::Corrupt | VaultError::Database(_) => {
            CommandError::UnlockFailed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Generated;

    #[test]
    fn debug_hides_the_generated_secret() {
        let generated = Generated {
            value: "correct-horse-battery".to_string(),
            entropy_bits: 77.0,
        };
        let printed = format!("{generated:?}");
        assert!(!printed.contains("correct-horse-battery"));
        assert!(printed.contains("<redacted>"));
        assert!(printed.contains("77"));
    }
}
