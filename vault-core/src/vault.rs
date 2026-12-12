//! Encrypted SQLite vault.
//!
//! The database stores only nonces, ciphertext, and a few integers. Entry
//! names and attachment bytes live inside the ciphertext. A lock file beside
//! the vault uses an OS advisory lock so a second process cannot open it.
//! There is no socket.
//!
//! # Backups
//!
//! Before each change, when backups are on, SQLite's online backup API copies
//! the committed file into `name.bak.1`, shifting the older copies up to
//! `name.bak.N`. The first successful open of a UTC day also writes
//! `name.daily.YYYY-MM-DD` when daily copies are on. Later edits do not
//! replace that file. The folder and the counts are stored in the vault.
//! The defaults are five rolling copies and seven daily copies, beside the
//! file. A missing folder does not block the change.
//!
//! A committed change cannot be undone except by restoring one of those files
//! by hand. Replacing the vault file with an older copy is not detected.
//! A backup taken before a password change or recovery-key change still opens
//! with the old secret unless the data key was rotated, which re-encrypts
//! every row and replaces both wraps. Old backups keep the previous data key.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use serde::Serialize;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{
    accept_password, blob_aad, decode_recovery_key, decrypt, derive_kek, encrypt, entry_aad,
    generate_key_file, generate_recovery_key, master_wrap_aad, random_key, random_salt,
    recovery_last_group_matches, recovery_wrap_aad, unwrap_key, wrap_key, CryptoError, KdfParams,
    Sealed, SecretKey, FORMAT_VERSION, KEY_LEN, NONCE_LEN, SALT_LEN,
};

/// Default number of rolling backups kept beside the vault.
pub const DEFAULT_BACKUP_COUNT: u32 = 5;

/// Largest rolling-backup count that will be accepted.
pub const MAX_BACKUP_COUNT: u32 = 25;

/// How many dated daily snapshots are kept by default.
pub const DAILY_SNAPSHOTS: usize = 7;

/// Largest number of dated daily snapshots that will be accepted.
pub const MAX_DAILY_SNAPSHOTS: u32 = 90;

/// Largest plaintext attachment, in bytes.
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

const SCHEMA: &str = "
CREATE TABLE header (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL,
    kdf_memory_kib INTEGER NOT NULL,
    kdf_iterations INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    key_file_required INTEGER NOT NULL CHECK (key_file_required IN (0, 1)),
    salt BLOB NOT NULL,
    wrapped_data_key BLOB NOT NULL,
    wrap_nonce BLOB NOT NULL,
    recovery_wrapped_data_key BLOB NOT NULL,
    recovery_nonce BLOB NOT NULL
);
CREATE TABLE entries (
    id BLOB PRIMARY KEY,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE blobs (
    id BLOB PRIMARY KEY,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);
";

/// Failure while opening or changing a vault file.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// Key derivation or authenticated decryption failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The filesystem rejected a read, write, or rename.
    #[error("the Hushbox file could not be read or written")]
    Io(#[from] io::Error),
    /// SQLite rejected a statement or the file is not a database.
    #[error("the Hushbox file is not usable")]
    Database(#[from] rusqlite::Error),
    /// Another process holds the lock file.
    #[error("this Hushbox is already open in another process")]
    Locked,
    /// `format_version` is not a version this build can migrate.
    #[error("this file uses a format this version of Hushbox cannot open")]
    UnsupportedVersion,
    /// The header or a row is the wrong shape to decrypt.
    #[error("the Hushbox file is damaged")]
    Corrupt,
    /// The caller asked to delete or read an id that is not stored.
    #[error("that item was not found")]
    NotFound,
    /// Plaintext is larger than [`MAX_ATTACHMENT_BYTES`].
    #[error("the attachment is larger than 10 MiB")]
    AttachmentTooLarge,
    /// [`Vault::create`] or [`write_key_file`] was pointed at a path that already exists.
    #[error("the file already exists")]
    AlreadyExists,
    /// The requested rolling-backup count is above [`MAX_BACKUP_COUNT`].
    #[error("the backup count is too large")]
    BackupCount,
    /// A backup folder was not a directory that can be used.
    #[error("the backup folder could not be used")]
    BackupDirectory,
    /// [`Vault::delete_backups_from_before_last_rotation`] was called before a rotation.
    #[error("the data key has not been rotated in this session")]
    NoRotation,
    /// A recovery-key confirmation was called with the wrong last group.
    #[error("the last group does not match")]
    Confirmation,
    /// A recovery-key confirmation was called before a key was generated.
    #[error("there is no recovery key waiting to be saved")]
    NoPendingRotation,
}

/// A recovery key that has been shown and not yet written.
///
/// Dropping this zeroizes the key and any password copy. Nothing has been
/// written to the vault file yet.
enum PendingRecovery {
    /// Same password, new data key, new recovery wrap.
    Rotation {
        recovery_key: SecretKey,
        password: Zeroizing<Vec<u8>>,
        key_file: Option<Zeroizing<Vec<u8>>>,
    },
    /// New password, new data key, new recovery wrap.
    PasswordRotation {
        recovery_key: SecretKey,
        current: Zeroizing<Vec<u8>>,
        new_password: Zeroizing<Vec<u8>>,
        key_file: Option<Zeroizing<Vec<u8>>>,
    },
    /// New recovery wrap only. The data key stays.
    Replacement { recovery_key: SecretKey },
}

/// Backup settings the UI may show. There is no secret in this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupStatus {
    /// Whether copies are written.
    pub enabled: bool,
    /// Chosen folder. Empty means beside the vault file.
    pub directory: String,
    /// Rolling copies kept before each change. Zero turns that copy off.
    pub rolling_count: u32,
    /// Dated copies kept. Zero turns the daily copy off.
    pub daily_count: u32,
    /// The chosen folder was missing the last time a copy should have been written.
    pub path_missing: bool,
    /// Backups are off and the open notice has not been dismissed.
    pub show_disabled_notice: bool,
}

/// An open vault. Dropping it zeroizes the data key, closes the database, and
/// releases the lock file.
pub struct Vault {
    /// Kept open so the OS holds the advisory lock until this value is dropped.
    #[allow(dead_code)]
    lock_file: File,
    path: PathBuf,
    backup_count: u32,
    /// When false, neither rolling nor daily copies are written.
    backup_enabled: bool,
    /// Empty means the copies sit beside the vault file.
    backup_directory: String,
    daily_count: u32,
    hide_disabled_notice: bool,
    /// Set when a copy was skipped because the chosen folder was missing.
    /// Cleared only after a copy is written.
    path_missing: bool,
    key_file_required: bool,
    conn: Connection,
    data_key: SecretKey,
    /// Stamps of `.bak.*` and `.daily.*` snapshots that still hold the
    /// pre-rotation data key. `None` until this session rotates the key.
    /// Each stamp is stored inside that snapshot file, so the match follows a
    /// rename and does not use an inode or a Windows file index.
    pre_rotation_backups: Option<Vec<[u8; 16]>>,
    /// Set when a new recovery key is shown, and cleared on commit or drop.
    pending_recovery: Option<PendingRecovery>,
}

impl Vault {
    /// Create a new vault at `path` and return it with the recovery key.
    ///
    /// The recovery key is not stored. The caller shows it once.
    ///
    /// # Errors
    ///
    /// Returns an error when the path exists, the parameters are rejected, or
    /// the file cannot be created.
    pub fn create(
        path: &Path,
        password: &[u8],
        key_file: Option<&[u8]>,
        params: &KdfParams,
        backup_count: u32,
    ) -> Result<(Self, SecretKey), VaultError> {
        check_backup_count(backup_count)?;
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        let lock_file = lock_exclusive(path)?;
        // `create_new` is the overwrite guard. `rename` replaces an existing
        // file on Unix, so the vault is written at its final path instead of
        // being moved onto it.
        let mut cleanup = RemoveFile::new(path);
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| {
                if error.kind() == ErrorKind::AlreadyExists {
                    VaultError::AlreadyExists
                } else {
                    VaultError::Io(error)
                }
            })?;
        let conn = Connection::open(path)?;
        configure(&conn)?;
        conn.execute_batch(SCHEMA)?;

        let salt = random_salt()?;
        let data_key = random_key()?;
        let kek = derive_kek(password, key_file, &salt, params)?;
        let master = wrap_key(&kek, &data_key, &master_wrap_aad(FORMAT_VERSION))?;
        let recovery_key = generate_recovery_key()?;
        let recovery = wrap_key(&recovery_key, &data_key, &recovery_wrap_aad(FORMAT_VERSION))?;
        write_header(&conn, params, &salt, &master, &recovery)?;
        close_conn(conn)?;
        restrict(path)?;
        sync_path(path)?;
        cleanup.disarm();

        let conn = Connection::open(path)?;
        configure(&conn)?;
        let mut vault = Self {
            lock_file,
            path: path.to_path_buf(),
            backup_count,
            backup_enabled: true,
            backup_directory: String::new(),
            daily_count: u32::try_from(DAILY_SNAPSHOTS).unwrap_or(0),
            hide_disabled_notice: false,
            path_missing: false,
            key_file_required: params.key_file_required(),
            conn,
            data_key,
            pre_rotation_backups: None,
            pending_recovery: None,
        };
        vault.load_backup_policy()?;
        vault.refresh_daily()?;
        Ok((vault, recovery_key))
    }

    /// Open a vault with the master password.
    ///
    /// # Errors
    ///
    /// A wrong password, a missing key file, and a tampered header all fail
    /// authentication. A busy lock file returns [`VaultError::Locked`].
    pub fn open(
        path: &Path,
        password: &[u8],
        key_file: Option<&[u8]>,
        backup_count: u32,
    ) -> Result<Self, VaultError> {
        let (vault, header) = Self::open_locked(path, backup_count)?;
        let kek = derive_kek(password, key_file, &header.salt, &header.params)?;
        let data_key = unwrap_key(&kek, &header.master, &master_wrap_aad(header.version))?;
        Self::finish_open(vault, data_key, header.params.key_file_required())
    }

    /// Open a vault with the printed recovery key. The key file is not used.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Crypto`] when the text or the wrap does not authenticate.
    pub fn open_with_recovery(
        path: &Path,
        recovery_text: &str,
        backup_count: u32,
    ) -> Result<Self, VaultError> {
        let (vault, header) = Self::open_locked(path, backup_count)?;
        let recovery = decode_recovery_key(recovery_text)?;
        let data_key = unwrap_key(
            &recovery,
            &header.recovery,
            &recovery_wrap_aad(header.version),
        )?;
        Self::finish_open(vault, data_key, header.params.key_file_required())
    }

    /// Path of the vault file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether unlock with the master password requires a key file.
    #[must_use]
    pub fn key_file_required(&self) -> bool {
        self.key_file_required
    }

    /// Insert or replace an encrypted entry. `updated_at` is stored in the clear.
    ///
    /// # Errors
    ///
    /// Returns an error when the backup or the database write fails.
    pub fn put_entry(
        &mut self,
        id: &[u8; 16],
        plaintext: &[u8],
        updated_at: i64,
    ) -> Result<(), VaultError> {
        let sealed = encrypt(&self.data_key, plaintext, &entry_aad(FORMAT_VERSION, id))?;
        self.mutate(|tx| {
            tx.execute(
                "INSERT INTO entries (id, nonce, ciphertext, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at",
                params![
                    id.as_slice(),
                    sealed.nonce.as_slice(),
                    sealed.ciphertext,
                    updated_at
                ],
            )?;
            Ok(())
        })
    }

    /// Ids of every stored entry, in database order.
    ///
    /// # Errors
    ///
    /// Returns an error when the table cannot be read.
    pub fn entry_ids(&self) -> Result<Vec<[u8; 16]>, VaultError> {
        let mut statement = self.conn.prepare("SELECT id FROM entries")?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(fixed_id(row?)?);
        }
        Ok(ids)
    }

    /// Decrypt one entry.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when the id is absent, and
    /// [`VaultError::Crypto`] when the row does not authenticate.
    pub fn get_entry(&self, id: &[u8; 16]) -> Result<secrecy::SecretSlice<u8>, VaultError> {
        let sealed = self.read_sealed("SELECT nonce, ciphertext FROM entries WHERE id = ?1", id)?;
        decrypt(&self.data_key, &sealed, &entry_aad(FORMAT_VERSION, id)).map_err(Into::into)
    }

    /// Delete an entry.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when the id is absent.
    pub fn delete_entry(&mut self, id: &[u8; 16]) -> Result<(), VaultError> {
        self.mutate(|tx| {
            let changed =
                tx.execute("DELETE FROM entries WHERE id = ?1", params![id.as_slice()])?;
            if changed == 0 {
                Err(VaultError::NotFound)
            } else {
                Ok(())
            }
        })
    }

    /// Encrypt and store an attachment.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::AttachmentTooLarge`] above 10 MiB.
    pub fn put_blob(&mut self, id: &[u8; 16], plaintext: &[u8]) -> Result<(), VaultError> {
        if plaintext.len() > MAX_ATTACHMENT_BYTES {
            return Err(VaultError::AttachmentTooLarge);
        }
        let sealed = encrypt(&self.data_key, plaintext, &blob_aad(FORMAT_VERSION, id))?;
        self.mutate(|tx| {
            tx.execute(
                "INSERT INTO blobs (id, nonce, ciphertext)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext",
                params![id.as_slice(), sealed.nonce.as_slice(), sealed.ciphertext],
            )?;
            Ok(())
        })
    }

    /// Decrypt one attachment.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] or [`VaultError::Crypto`].
    pub fn get_blob(&self, id: &[u8; 16]) -> Result<secrecy::SecretSlice<u8>, VaultError> {
        let sealed = self.read_sealed("SELECT nonce, ciphertext FROM blobs WHERE id = ?1", id)?;
        decrypt(&self.data_key, &sealed, &blob_aad(FORMAT_VERSION, id)).map_err(Into::into)
    }

    /// Delete an attachment.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] when the id is absent.
    pub fn delete_blob(&mut self, id: &[u8; 16]) -> Result<(), VaultError> {
        self.mutate(|tx| {
            let changed = tx.execute("DELETE FROM blobs WHERE id = ?1", params![id.as_slice()])?;
            if changed == 0 {
                Err(VaultError::NotFound)
            } else {
                Ok(())
            }
        })
    }

    /// Re-wrap the data key with a new master password. The data key does not change.
    ///
    /// `current` is checked by unwrapping the stored key. The key file, when
    /// the vault uses one, is required for both the old and the new wrap.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Crypto`] when `current` does not open the vault.
    pub fn change_password(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
        new_password: &[u8],
    ) -> Result<(), VaultError> {
        let header = read_header(&self.conn)?;
        self.verify_password(current, key_file, &header)?;
        let salt = random_salt()?;
        let new_kek = derive_kek(new_password, key_file, &salt, &header.params)?;
        let wrapped = wrap_key(&new_kek, &self.data_key, &master_wrap_aad(header.version))?;
        self.mutate(|tx| {
            tx.execute(
                "UPDATE header SET salt = ?1, wrapped_data_key = ?2, wrap_nonce = ?3 WHERE id = 1",
                params![
                    salt.as_slice(),
                    wrapped.ciphertext,
                    wrapped.nonce.as_slice()
                ],
            )?;
            Ok(())
        })
    }

    /// Generate a recovery key for a password change that also rotates the data key.
    ///
    /// The current password is checked and the new password is accepted or
    /// refused. Nothing is written. [`Self::commit_password_and_data_key_rotation`]
    /// changes the password, rotates, and replaces both wraps after the last
    /// group of this key has been confirmed. Locking discards the key.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Crypto`] when `current` does not open the vault
    /// or `new_password` is refused.
    pub fn begin_password_and_data_key_rotation(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
        new_password: &[u8],
    ) -> Result<SecretKey, VaultError> {
        let header = read_header(&self.conn)?;
        self.verify_password(current, key_file, &header)?;
        accept_password(new_password).map_err(VaultError::Crypto)?;
        let recovery_key = generate_recovery_key()?;
        self.pending_recovery = Some(PendingRecovery::PasswordRotation {
            recovery_key: copy_secret_key(&recovery_key),
            current: Zeroizing::new(current.to_vec()),
            new_password: Zeroizing::new(new_password.to_vec()),
            key_file: key_file.map(|bytes| Zeroizing::new(bytes.to_vec())),
        });
        Ok(recovery_key)
    }

    /// Change the password, rotate the data key, and replace both wraps.
    ///
    /// `last_group` must be the last group from
    /// [`Self::begin_password_and_data_key_rotation`]. A mismatch writes nothing,
    /// so the previous password and recovery key still open the file. After a
    /// successful commit, older snapshots can be deleted with
    /// [`Self::delete_backups_from_before_last_rotation`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoPendingRotation`] when this change is not waiting,
    /// and [`VaultError::Confirmation`] when the last group does not match.
    pub fn commit_password_and_data_key_rotation(
        &mut self,
        last_group: &str,
    ) -> Result<SecretKey, VaultError> {
        let (current, new_password, key_file, recovery_key) = match &self.pending_recovery {
            Some(PendingRecovery::PasswordRotation {
                recovery_key,
                current,
                new_password,
                key_file,
            }) => {
                if !recovery_last_group_matches(recovery_key, last_group) {
                    return Err(VaultError::Confirmation);
                }
                (
                    current.clone(),
                    new_password.clone(),
                    key_file.clone(),
                    copy_secret_key(recovery_key),
                )
            }
            Some(_) | None => return Err(VaultError::NoPendingRotation),
        };
        let header = read_header(&self.conn)?;
        let key_file_bytes = key_file.as_ref().map(|bytes| bytes.as_slice());
        if let Err(error) = self.verify_password(&current, key_file_bytes, &header) {
            self.pending_recovery = None;
            return Err(error);
        }
        let salt = random_salt()?;
        let kek = derive_kek(&new_password, key_file_bytes, &salt, &header.params)?;
        let recovery_key = self.install_rotated_data_key(&kek, &salt, recovery_key)?;
        self.pending_recovery = None;
        Ok(recovery_key)
    }

    /// Generate a replacement recovery key and hold it. The file is not written.
    ///
    /// [`Self::commit_recovery_key_replacement`] writes the new wrap after the
    /// last group is confirmed. The data key does not change. Locking discards
    /// the key, and the previous recovery key still opens the file.
    pub fn begin_recovery_key_replacement(&mut self) -> Result<SecretKey, VaultError> {
        let recovery_key = generate_recovery_key()?;
        self.pending_recovery = Some(PendingRecovery::Replacement {
            recovery_key: copy_secret_key(&recovery_key),
        });
        Ok(recovery_key)
    }

    /// Write the recovery wrap from [`Self::begin_recovery_key_replacement`].
    ///
    /// A mismatch writes nothing. Backups taken before the write still open
    /// with the previous recovery key.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoPendingRotation`] when no replacement is waiting,
    /// and [`VaultError::Confirmation`] when the last group does not match.
    pub fn commit_recovery_key_replacement(
        &mut self,
        last_group: &str,
    ) -> Result<SecretKey, VaultError> {
        let recovery_key = match &self.pending_recovery {
            Some(PendingRecovery::Replacement { recovery_key }) => {
                if !recovery_last_group_matches(recovery_key, last_group) {
                    return Err(VaultError::Confirmation);
                }
                copy_secret_key(recovery_key)
            }
            Some(_) | None => return Err(VaultError::NoPendingRotation),
        };
        let wrapped = wrap_key(
            &recovery_key,
            &self.data_key,
            &recovery_wrap_aad(FORMAT_VERSION),
        )?;
        self.mutate(|tx| {
            tx.execute(
                "UPDATE header
                 SET recovery_wrapped_data_key = ?1, recovery_nonce = ?2
                 WHERE id = 1",
                params![wrapped.ciphertext, wrapped.nonce.as_slice()],
            )?;
            Ok(())
        })?;
        self.pending_recovery = None;
        Ok(recovery_key)
    }

    /// Generate a new recovery key for a data-key rotation, and hold it.
    ///
    /// The password is checked. The key is not written. No snapshot is taken
    /// and no row is re-encrypted. [`Self::commit_recovery_key_rotation`]
    /// does that work after the last group of this key has been confirmed.
    /// Locking or dropping the vault discards the key.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Crypto`] when `current` does not open the vault.
    pub fn begin_recovery_key_rotation(
        &mut self,
        current: &[u8],
        key_file: Option<&[u8]>,
    ) -> Result<SecretKey, VaultError> {
        let header = read_header(&self.conn)?;
        self.verify_password(current, key_file, &header)?;
        let recovery_key = generate_recovery_key()?;
        self.pending_recovery = Some(PendingRecovery::Rotation {
            recovery_key: copy_secret_key(&recovery_key),
            password: Zeroizing::new(current.to_vec()),
            key_file: key_file.map(|bytes| Zeroizing::new(bytes.to_vec())),
        });
        Ok(recovery_key)
    }

    /// Snapshot, rotate, re-encrypt, and replace both wraps.
    ///
    /// `last_group` must be the last group of the key from
    /// [`Self::begin_recovery_key_rotation`]. A mismatch writes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoPendingRotation`] when this rotation is not
    /// waiting, and [`VaultError::Confirmation`] when the last group does not match.
    pub fn commit_recovery_key_rotation(
        &mut self,
        last_group: &str,
    ) -> Result<SecretKey, VaultError> {
        let (password, key_file, recovery_key) = match &self.pending_recovery {
            Some(PendingRecovery::Rotation {
                recovery_key,
                password,
                key_file,
            }) => {
                if !recovery_last_group_matches(recovery_key, last_group) {
                    return Err(VaultError::Confirmation);
                }
                (
                    password.clone(),
                    key_file.clone(),
                    copy_secret_key(recovery_key),
                )
            }
            Some(_) | None => return Err(VaultError::NoPendingRotation),
        };
        let header = read_header(&self.conn)?;
        let key_file_bytes = key_file.as_ref().map(|bytes| bytes.as_slice());
        if let Err(error) = self.verify_password(&password, key_file_bytes, &header) {
            self.pending_recovery = None;
            return Err(error);
        }
        let salt = random_salt()?;
        let kek = derive_kek(&password, key_file_bytes, &salt, &header.params)?;
        let recovery_key = self.install_rotated_data_key(&kek, &salt, recovery_key)?;
        self.pending_recovery = None;
        Ok(recovery_key)
    }

    /// Close the vault and zeroize the data key.
    pub fn lock(self) {}

    fn open_locked(path: &Path, backup_count: u32) -> Result<(Opening, Header), VaultError> {
        check_backup_count(backup_count)?;
        if !path.exists() {
            return Err(VaultError::Io(io::Error::new(
                ErrorKind::NotFound,
                "vault file is missing",
            )));
        }
        let lock_file = lock_exclusive(path)?;
        let conn = Connection::open(path)?;
        configure(&conn)?;
        let version = read_format_version(&conn)?;
        migrate(version)?;
        let header = read_header(&conn)?;
        Ok((
            Opening {
                lock_file,
                path: path.to_path_buf(),
                backup_count,
                conn,
            },
            header,
        ))
    }

    fn finish_open(
        self_open: Opening,
        data_key: SecretKey,
        key_file_required: bool,
    ) -> Result<Self, VaultError> {
        let mut vault = Self {
            lock_file: self_open.lock_file,
            path: self_open.path,
            backup_count: self_open.backup_count,
            backup_enabled: true,
            backup_directory: String::new(),
            daily_count: u32::try_from(DAILY_SNAPSHOTS).unwrap_or(0),
            hide_disabled_notice: false,
            path_missing: false,
            key_file_required,
            conn: self_open.conn,
            data_key,
            pre_rotation_backups: None,
            pending_recovery: None,
        };
        vault.load_backup_policy()?;
        vault.refresh_daily()?;
        Ok(vault)
    }

    fn mutate<T>(
        &mut self,
        body: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.rotate_backups()?;
        let tx = self.conn.transaction()?;
        let value = body(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    fn rotate_backups(&mut self) -> Result<(), VaultError> {
        if !self.backup_enabled || self.backup_count == 0 {
            return Ok(());
        }
        if self.backup_blocked() {
            self.path_missing = true;
            return Ok(());
        }
        self.prune_rolling()?;
        let _ = fs::remove_file(self.backup_file(&format!(".bak.{}", self.backup_count)));
        for index in (1..self.backup_count).rev() {
            let from = self.backup_file(&format!(".bak.{index}"));
            let to = self.backup_file(&format!(".bak.{}", index + 1));
            if from.exists() {
                fs::rename(&from, &to)?;
            }
        }
        snapshot(&self.conn, &self.backup_file(".bak.1"))?;
        self.path_missing = false;
        Ok(())
    }

    fn refresh_daily(&mut self) -> Result<(), VaultError> {
        if !self.backup_enabled || self.daily_count == 0 {
            return Ok(());
        }
        if self.backup_blocked() {
            self.path_missing = true;
            return Ok(());
        }
        let dest = self.backup_file(&format!(".daily.{}", utc_date_stamp(SystemTime::now())));
        if !dest.exists() {
            snapshot(&self.conn, &dest)?;
        }
        if let (Some(dir), Some(name)) = (self.backup_parent(), self.vault_file_name()) {
            prune_daily_snapshots(&dir, name, usize::try_from(self.daily_count).unwrap_or(0))?;
        }
        self.path_missing = false;
        Ok(())
    }

    /// Settings for the backup copies. This contains no secrets.
    #[must_use]
    pub fn backup_status(&self) -> BackupStatus {
        BackupStatus {
            enabled: self.backup_enabled,
            directory: self.backup_directory.clone(),
            rolling_count: self.backup_count,
            daily_count: self.daily_count,
            path_missing: self.path_missing,
            show_disabled_notice: !self.backup_enabled && !self.hide_disabled_notice,
        }
    }

    /// Store whether copies are written and how many are kept.
    ///
    /// Enabling backups clears the dismissed notice, so turning them off later
    /// shows it again. A missing folder does not reject the change.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::BackupCount`] when a count is above its maximum,
    /// or when backups are on and both counts are zero.
    pub fn set_backup_policy(
        &mut self,
        enabled: bool,
        rolling_count: u32,
        daily_count: u32,
    ) -> Result<(), VaultError> {
        if rolling_count > MAX_BACKUP_COUNT || daily_count > MAX_DAILY_SNAPSHOTS {
            return Err(VaultError::BackupCount);
        }
        if enabled && rolling_count == 0 && daily_count == 0 {
            return Err(VaultError::BackupCount);
        }
        self.backup_enabled = enabled;
        self.backup_count = rolling_count;
        self.daily_count = daily_count;
        if enabled {
            self.hide_disabled_notice = false;
        }
        self.apply_backup_change()
    }

    /// Store a folder for later copies. The folder must already exist.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::BackupDirectory`] when the path is not a directory
    /// or cannot be stored.
    pub fn set_backup_directory(&mut self, directory: &Path) -> Result<(), VaultError> {
        let canonical = directory
            .canonicalize()
            .map_err(|_| VaultError::BackupDirectory)?;
        if !canonical.is_dir() {
            return Err(VaultError::BackupDirectory);
        }
        let Some(text) = canonical.to_str() else {
            return Err(VaultError::BackupDirectory);
        };
        if text.is_empty() || text.len() > 1024 {
            return Err(VaultError::BackupDirectory);
        }
        self.backup_directory = text.to_string();
        self.apply_backup_change()
    }

    /// Put later copies beside the vault file again.
    ///
    /// # Errors
    ///
    /// Returns an error when the setting cannot be stored.
    pub fn clear_backup_directory(&mut self) -> Result<(), VaultError> {
        self.backup_directory.clear();
        self.apply_backup_change()
    }

    /// Remember that the backups-off notice should stay hidden.
    ///
    /// # Errors
    ///
    /// Returns an error when the setting cannot be stored.
    pub fn dismiss_backup_notice(&mut self) -> Result<(), VaultError> {
        self.hide_disabled_notice = true;
        self.write_backup_policy()?;
        sync_path(&self.path)
    }

    fn apply_backup_change(&mut self) -> Result<(), VaultError> {
        self.write_backup_policy()?;
        sync_path(&self.path)?;
        self.note_backup_directory();
        if !self.backup_enabled || self.path_missing {
            return Ok(());
        }
        self.prune_rolling()?;
        if self.daily_count == 0 {
            if let (Some(dir), Some(name)) = (self.backup_parent(), self.vault_file_name()) {
                prune_daily_snapshots(&dir, name, 0)?;
            }
        }
        if self.backup_count > 0 {
            self.rotate_backups()?;
        }
        if self.daily_count > 0 {
            self.refresh_daily()?;
        }
        Ok(())
    }

    fn load_backup_policy(&mut self) -> Result<(), VaultError> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS backup_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                directory TEXT NOT NULL,
                rolling_count INTEGER NOT NULL,
                daily_count INTEGER NOT NULL,
                hide_disabled_notice INTEGER NOT NULL CHECK (hide_disabled_notice IN (0, 1))
            );",
        )?;
        let row = self
            .conn
            .query_row(
                "SELECT enabled, directory, rolling_count, daily_count, hide_disabled_notice
                 FROM backup_policy WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((enabled, directory, rolling, daily, hide)) = row else {
            self.note_backup_directory();
            return self.write_backup_policy();
        };
        if (enabled != 0 && enabled != 1)
            || (hide != 0 && hide != 1)
            || !(0..=i64::from(MAX_BACKUP_COUNT)).contains(&rolling)
            || !(0..=i64::from(MAX_DAILY_SNAPSHOTS)).contains(&daily)
        {
            return Err(VaultError::Corrupt);
        }
        self.backup_enabled = enabled == 1;
        self.backup_directory = directory;
        self.backup_count = u32::try_from(rolling).unwrap_or(0);
        self.daily_count = u32::try_from(daily).unwrap_or(0);
        self.hide_disabled_notice = hide == 1;
        self.note_backup_directory();
        Ok(())
    }

    fn write_backup_policy(&self) -> Result<(), VaultError> {
        self.conn.execute(
            "INSERT INTO backup_policy (
                id, enabled, directory, rolling_count, daily_count, hide_disabled_notice
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                directory = excluded.directory,
                rolling_count = excluded.rolling_count,
                daily_count = excluded.daily_count,
                hide_disabled_notice = excluded.hide_disabled_notice",
            params![
                i64::from(u8::from(self.backup_enabled)),
                self.backup_directory,
                i64::from(self.backup_count),
                i64::from(self.daily_count),
                i64::from(u8::from(self.hide_disabled_notice)),
            ],
        )?;
        Ok(())
    }

    fn note_backup_directory(&mut self) {
        if !self.backup_enabled {
            self.path_missing = false;
            return;
        }
        if self.backup_blocked() {
            self.path_missing = true;
        }
    }

    fn backup_blocked(&self) -> bool {
        if self.backup_directory.is_empty() {
            return false;
        }
        !Path::new(&self.backup_directory).is_dir()
    }

    fn backup_parent(&self) -> Option<PathBuf> {
        if self.backup_directory.is_empty() {
            return self
                .path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf);
        }
        Some(PathBuf::from(&self.backup_directory))
    }

    fn backup_file(&self, suffix: &str) -> PathBuf {
        if self.backup_directory.is_empty() {
            return sibling(&self.path, suffix);
        }
        let mut name = self
            .path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("hushbox"))
            .to_os_string();
        name.push(suffix);
        PathBuf::from(&self.backup_directory).join(name)
    }

    fn vault_file_name(&self) -> Option<&str> {
        self.path.file_name().and_then(|name| name.to_str())
    }

    fn extra_backup_dir(&self) -> Option<PathBuf> {
        if self.backup_directory.is_empty() {
            None
        } else {
            Some(PathBuf::from(&self.backup_directory))
        }
    }

    fn prune_rolling(&self) -> Result<(), VaultError> {
        let Some(dir) = self.backup_parent() else {
            return Ok(());
        };
        if !dir.is_dir() {
            return Ok(());
        }
        let Some(vault_name) = self.vault_file_name() else {
            return Ok(());
        };
        let prefix = format!("{vault_name}.bak.");
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(rest) = name.strip_prefix(&prefix) else {
                continue;
            };
            let Ok(index) = rest.parse::<u32>() else {
                continue;
            };
            if index > self.backup_count {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn verify_password(
        &self,
        current: &[u8],
        key_file: Option<&[u8]>,
        header: &Header,
    ) -> Result<(), VaultError> {
        let kek = derive_kek(current, key_file, &header.salt, &header.params)?;
        let opened = unwrap_key(&kek, &header.master, &master_wrap_aad(header.version))?;
        if opened
            .expose_secret()
            .ct_eq(self.data_key.expose_secret())
            .unwrap_u8()
            != 1
        {
            return Err(VaultError::Crypto(CryptoError::Authentication));
        }
        Ok(())
    }

    fn install_rotated_data_key(
        &mut self,
        kek: &SecretKey,
        salt: &[u8; SALT_LEN],
        recovery_key: SecretKey,
    ) -> Result<SecretKey, VaultError> {
        let entries = self.load_entries()?;
        let blobs = self.load_blobs()?;
        let new_key = random_key()?;
        let master = wrap_key(kek, &new_key, &master_wrap_aad(FORMAT_VERSION))?;
        let recovery = wrap_key(&recovery_key, &new_key, &recovery_wrap_aad(FORMAT_VERSION))?;
        let mut entry_rows = Vec::with_capacity(entries.len());
        for entry in &entries {
            let sealed = encrypt(
                &new_key,
                entry.plaintext.expose_secret(),
                &entry_aad(FORMAT_VERSION, &entry.id),
            )?;
            entry_rows.push((entry.id, entry.updated_at, sealed));
        }
        let mut blob_rows = Vec::with_capacity(blobs.len());
        for blob in &blobs {
            let sealed = encrypt(
                &new_key,
                blob.plaintext.expose_secret(),
                &blob_aad(FORMAT_VERSION, &blob.id),
            )?;
            blob_rows.push((blob.id, sealed));
        }
        // The snapshot is taken before the transaction, so a failed commit
        // leaves the previous vault file unchanged and keeps that snapshot.
        self.rotate_backups()?;
        let extra = self.extra_backup_dir();
        let prior_backups = collect_backup_ids(&self.path, extra.as_deref())?;
        let tx = self.conn.transaction()?;
        for (id, updated_at, sealed) in &entry_rows {
            tx.execute(
                "UPDATE entries
                 SET nonce = ?1, ciphertext = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![
                    sealed.nonce.as_slice(),
                    sealed.ciphertext,
                    updated_at,
                    id.as_slice()
                ],
            )?;
        }
        for (id, sealed) in &blob_rows {
            tx.execute(
                "UPDATE blobs SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
                params![sealed.nonce.as_slice(), sealed.ciphertext, id.as_slice()],
            )?;
        }
        tx.execute(
            "UPDATE header
             SET salt = ?1, wrapped_data_key = ?2, wrap_nonce = ?3,
                 recovery_wrapped_data_key = ?4, recovery_nonce = ?5
             WHERE id = 1",
            params![
                salt.as_slice(),
                master.ciphertext,
                master.nonce.as_slice(),
                recovery.ciphertext,
                recovery.nonce.as_slice()
            ],
        )?;
        confirm_rotation(&tx, kek, &new_key, &recovery_key, &entries, &blobs)?;
        tx.commit()?;
        self.data_key = new_key;
        self.pre_rotation_backups = Some(prior_backups);
        Ok(recovery_key)
    }

    /// Delete `.bak.*` and `.daily.*` files that still hold the pre-rotation data key.
    ///
    /// The caller offers this after a rotation. Later snapshots are left in place.
    /// Each snapshot carries a random stamp inside the file, so a later rename
    /// is still removed. The match does not use an inode or a file index.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoRotation`] when this session has not rotated the data key.
    pub fn delete_backups_from_before_last_rotation(&mut self) -> Result<usize, VaultError> {
        let Some(ids) = self.pre_rotation_backups.clone() else {
            return Err(VaultError::NoRotation);
        };
        let extra = self.extra_backup_dir();
        let removed = delete_backup_ids(&self.path, extra.as_deref(), &ids)?;
        self.pre_rotation_backups = Some(Vec::new());
        Ok(removed)
    }

    /// Write a new vault with a new data key. The live data key is not wrapped in the copy.
    ///
    /// # Errors
    ///
    /// Returns an error when the destination exists or a row cannot be copied.
    pub fn export_encrypted(
        &self,
        path: &Path,
        password: &[u8],
        params: &KdfParams,
    ) -> Result<SecretKey, VaultError> {
        let entries = self.load_entries()?;
        let blobs = self.load_blobs()?;
        let (mut exported, recovery) = Self::create(path, password, None, params, 0)?;
        for entry in &entries {
            exported.put_entry(&entry.id, entry.plaintext.expose_secret(), entry.updated_at)?;
        }
        for blob in &blobs {
            exported.put_blob(&blob.id, blob.plaintext.expose_secret())?;
        }
        Ok(recovery)
    }

    fn load_entries(&self) -> Result<Vec<PlainEntry>, VaultError> {
        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext, updated_at FROM entries")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (id, nonce, ciphertext, updated_at) = row?;
            let id = fixed_id(id)?;
            let sealed = Sealed {
                nonce: fixed_nonce(nonce)?,
                ciphertext,
            };
            let plaintext = decrypt(&self.data_key, &sealed, &entry_aad(FORMAT_VERSION, &id))?;
            entries.push(PlainEntry {
                id,
                plaintext,
                updated_at,
            });
        }
        Ok(entries)
    }

    fn load_blobs(&self) -> Result<Vec<PlainBlob>, VaultError> {
        let mut statement = self
            .conn
            .prepare("SELECT id, nonce, ciphertext FROM blobs")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut blobs = Vec::new();
        for row in rows {
            let (id, nonce, ciphertext) = row?;
            let id = fixed_id(id)?;
            let sealed = Sealed {
                nonce: fixed_nonce(nonce)?,
                ciphertext,
            };
            let plaintext = decrypt(&self.data_key, &sealed, &blob_aad(FORMAT_VERSION, &id))?;
            blobs.push(PlainBlob { id, plaintext });
        }
        Ok(blobs)
    }

    fn read_sealed(&self, sql: &str, id: &[u8; 16]) -> Result<Sealed, VaultError> {
        let row = self
            .conn
            .query_row(sql, params![id.as_slice()], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .optional()?;
        let Some((nonce, ciphertext)) = row else {
            return Err(VaultError::NotFound);
        };
        Ok(Sealed {
            nonce: fixed_nonce(nonce)?,
            ciphertext,
        })
    }
}

struct PlainEntry {
    id: [u8; 16],
    plaintext: secrecy::SecretSlice<u8>,
    updated_at: i64,
}

struct PlainBlob {
    id: [u8; 16],
    plaintext: secrecy::SecretSlice<u8>,
}

struct Opening {
    lock_file: File,
    path: PathBuf,
    backup_count: u32,
    conn: Connection,
}

struct Header {
    version: u32,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    master: Sealed,
    recovery: Sealed,
}

fn check_backup_count(count: u32) -> Result<(), VaultError> {
    if count > MAX_BACKUP_COUNT {
        Err(VaultError::BackupCount)
    } else {
        Ok(())
    }
}

fn configure(conn: &Connection) -> Result<(), VaultError> {
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA secure_delete = ON;
         PRAGMA foreign_keys = ON;",
    )?;
    conn.busy_timeout(Duration::from_secs(1))?;
    Ok(())
}

fn write_header(
    conn: &Connection,
    params: &KdfParams,
    salt: &[u8; SALT_LEN],
    master: &Sealed,
    recovery: &Sealed,
) -> Result<(), VaultError> {
    conn.execute(
        "INSERT INTO header (
            id, format_version, kdf_memory_kib, kdf_iterations, kdf_parallelism,
            key_file_required, salt, wrapped_data_key, wrap_nonce,
            recovery_wrapped_data_key, recovery_nonce
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            FORMAT_VERSION,
            params.memory_kib(),
            params.iterations(),
            params.parallelism(),
            i64::from(params.key_file_required()),
            salt.as_slice(),
            master.ciphertext,
            master.nonce.as_slice(),
            recovery.ciphertext,
            recovery.nonce.as_slice(),
        ],
    )?;
    Ok(())
}

fn read_format_version(conn: &Connection) -> Result<u32, VaultError> {
    let version: i64 = conn.query_row(
        "SELECT format_version FROM header WHERE id = 1",
        [],
        |row| row.get(0),
    )?;
    u32::try_from(version).map_err(|_| VaultError::Corrupt)
}

/// Migration hook. Version 1 is current; anything else is refused until a
/// migration is added here.
fn migrate(version: u32) -> Result<(), VaultError> {
    if version == FORMAT_VERSION {
        Ok(())
    } else {
        Err(VaultError::UnsupportedVersion)
    }
}

fn read_header(conn: &Connection) -> Result<Header, VaultError> {
    let row = conn.query_row(
        "SELECT format_version, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                key_file_required, salt, wrapped_data_key, wrap_nonce,
                recovery_wrapped_data_key, recovery_nonce
         FROM header WHERE id = 1",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                row.get::<_, Vec<u8>>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
            ))
        },
    )?;
    let (
        version,
        memory,
        iterations,
        parallelism,
        key_file,
        salt,
        wrapped,
        nonce,
        recovery,
        recovery_nonce,
    ) = row;
    let version = u32::try_from(version).map_err(|_| VaultError::Corrupt)?;
    let memory = u32::try_from(memory).map_err(|_| VaultError::Corrupt)?;
    let iterations = u32::try_from(iterations).map_err(|_| VaultError::Corrupt)?;
    let parallelism = u32::try_from(parallelism).map_err(|_| VaultError::Corrupt)?;
    if key_file != 0 && key_file != 1 {
        return Err(VaultError::Corrupt);
    }
    let params = KdfParams::try_new(memory, iterations, parallelism, key_file == 1)?;
    if salt.len() != SALT_LEN {
        return Err(VaultError::Corrupt);
    }
    let mut salt_bytes = [0u8; SALT_LEN];
    salt_bytes.copy_from_slice(&salt);
    Ok(Header {
        version,
        params,
        salt: salt_bytes,
        master: Sealed {
            nonce: fixed_nonce(nonce)?,
            ciphertext: wrapped,
        },
        recovery: Sealed {
            nonce: fixed_nonce(recovery_nonce)?,
            ciphertext: recovery,
        },
    })
}

fn fixed_id(bytes: Vec<u8>) -> Result<[u8; 16], VaultError> {
    let mut id = [0u8; 16];
    if bytes.len() != 16 {
        return Err(VaultError::Corrupt);
    }
    id.copy_from_slice(&bytes);
    Ok(id)
}

fn fixed_nonce(bytes: Vec<u8>) -> Result<[u8; NONCE_LEN], VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    if bytes.len() != NONCE_LEN {
        return Err(VaultError::Corrupt);
    }
    nonce.copy_from_slice(&bytes);
    Ok(nonce)
}

fn snapshot(src: &Connection, dest: &Path) -> Result<(), VaultError> {
    let tmp = sibling(dest, ".tmp");
    let mut cleanup = RemoveFile::new(&tmp);
    let mut dst = Connection::open(&tmp)?;
    {
        let backup = rusqlite::backup::Backup::new(src, &mut dst)?;
        loop {
            match backup.step(-1)? {
                rusqlite::backup::StepResult::Done => break,
                rusqlite::backup::StepResult::More => {}
                rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked => {
                    return Err(VaultError::Locked);
                }
                _ => return Err(VaultError::Corrupt),
            }
        }
    }
    close_conn(dst)?;
    stamp_snapshot(&tmp)?;
    sync_path(&tmp)?;
    if dest.exists() {
        return Err(VaultError::AlreadyExists);
    }
    fs::rename(&tmp, dest)?;
    cleanup.disarm();
    restrict(dest)?;
    sync_path(dest)?;
    Ok(())
}

fn lock_exclusive(vault: &Path) -> Result<File, VaultError> {
    let path = sibling(vault, ".lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    restrict(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(VaultError::Locked),
        Err(std::fs::TryLockError::Error(error)) => Err(VaultError::Io(error)),
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("hushbox"))
        .to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn utc_date_stamp(time: SystemTime) -> String {
    let (year, month, day) = utc_ymd(time);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Howard Hinnant's `civil_from_days`, with `days` counted from 1970-01-01.
fn utc_ymd(time: SystemTime) -> (i32, u32, u32) {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year_of_era = yoe as i64 + era * 400;
    let day_of_year = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = if month_part < 10 {
        month_part + 3
    } else {
        month_part - 9
    };
    let year = if month <= 2 {
        year_of_era + 1
    } else {
        year_of_era
    };
    (year as i32, month as u32, day as u32)
}

fn prune_daily_snapshots(dir: &Path, vault_name: &str, keep: usize) -> Result<(), VaultError> {
    if dir.as_os_str().is_empty() || !dir.is_dir() {
        return Ok(());
    }
    let prefix = format!("{vault_name}.daily.");
    let mut dated = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(date) = name.strip_prefix(&prefix) else {
            continue;
        };
        if is_ymd(date) {
            dated.push((date.to_string(), entry.path()));
        }
    }
    dated.sort_by(|left, right| left.0.cmp(&right.0));
    if dated.len() > keep {
        let remove = dated.len() - keep;
        for (_, path) in dated.into_iter().take(remove) {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn copy_secret_key(key: &SecretKey) -> SecretKey {
    let mut copy = SecretBox::<[u8; KEY_LEN]>::default();
    copy.expose_secret_mut()
        .copy_from_slice(key.expose_secret());
    copy
}

fn confirm_rotation(
    tx: &rusqlite::Transaction<'_>,
    kek: &SecretKey,
    new_key: &SecretKey,
    recovery_key: &SecretKey,
    entries: &[PlainEntry],
    blobs: &[PlainBlob],
) -> Result<(), VaultError> {
    #[cfg(test)]
    if FAIL_ROTATION_VERIFY.with(|flag| flag.replace(false)) {
        return Err(VaultError::Corrupt);
    }
    let entry_count: i64 = tx.query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))?;
    let blob_count: i64 = tx.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))?;
    if entry_count as usize != entries.len() || blob_count as usize != blobs.len() {
        return Err(VaultError::Corrupt);
    }
    for entry in entries {
        let sealed = sealed_at(
            tx,
            "SELECT nonce, ciphertext FROM entries WHERE id = ?1",
            &entry.id,
        )?;
        let plain = decrypt(new_key, &sealed, &entry_aad(FORMAT_VERSION, &entry.id))?;
        if plain
            .expose_secret()
            .ct_eq(entry.plaintext.expose_secret())
            .unwrap_u8()
            != 1
        {
            return Err(VaultError::Corrupt);
        }
    }
    for blob in blobs {
        let sealed = sealed_at(
            tx,
            "SELECT nonce, ciphertext FROM blobs WHERE id = ?1",
            &blob.id,
        )?;
        let plain = decrypt(new_key, &sealed, &blob_aad(FORMAT_VERSION, &blob.id))?;
        if plain
            .expose_secret()
            .ct_eq(blob.plaintext.expose_secret())
            .unwrap_u8()
            != 1
        {
            return Err(VaultError::Corrupt);
        }
    }
    let header = read_header(tx)?;
    let master = unwrap_key(kek, &header.master, &master_wrap_aad(header.version))?;
    let recovery = unwrap_key(
        recovery_key,
        &header.recovery,
        &recovery_wrap_aad(header.version),
    )?;
    if master
        .expose_secret()
        .ct_eq(new_key.expose_secret())
        .unwrap_u8()
        != 1
        || recovery
            .expose_secret()
            .ct_eq(new_key.expose_secret())
            .unwrap_u8()
            != 1
    {
        return Err(VaultError::Corrupt);
    }
    Ok(())
}

fn sealed_at(conn: &Connection, sql: &str, id: &[u8; 16]) -> Result<Sealed, VaultError> {
    let row = conn
        .query_row(sql, params![id.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .optional()?;
    let Some((nonce, ciphertext)) = row else {
        return Err(VaultError::Corrupt);
    };
    Ok(Sealed {
        nonce: fixed_nonce(nonce)?,
        ciphertext,
    })
}

fn collect_backup_ids(vault: &Path, extra: Option<&Path>) -> Result<Vec<[u8; 16]>, VaultError> {
    let mut ids = Vec::new();
    for path in backup_paths_including(vault, extra)? {
        if let Some(stamp) = read_snapshot_stamp(&path)? {
            ids.push(stamp);
        }
    }
    Ok(ids)
}

fn delete_backup_ids(
    vault: &Path,
    extra: Option<&Path>,
    ids: &[[u8; 16]],
) -> Result<usize, VaultError> {
    let mut removed = 0;
    for path in backup_paths_including(vault, extra)? {
        let Some(stamp) = read_snapshot_stamp(&path)? else {
            continue;
        };
        if ids.contains(&stamp) {
            fs::remove_file(path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn stamp_snapshot(path: &Path) -> Result<(), VaultError> {
    let key = random_key()?;
    let id = &key.expose_secret()[..16];
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vault_snapshot_stamp (id BLOB NOT NULL);
         DELETE FROM vault_snapshot_stamp;",
    )?;
    conn.execute(
        "INSERT INTO vault_snapshot_stamp (id) VALUES (?1)",
        params![id],
    )?;
    close_conn(conn)
}

fn read_snapshot_stamp(path: &Path) -> Result<Option<[u8; 16]>, VaultError> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let present: bool = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_snapshot_stamp'",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !present {
        return Ok(None);
    }
    let bytes: Option<Vec<u8>> = conn
        .query_row("SELECT id FROM vault_snapshot_stamp LIMIT 1", [], |row| {
            row.get(0)
        })
        .optional()?;
    match bytes {
        Some(bytes) if bytes.len() == 16 => {
            let mut id = [0u8; 16];
            id.copy_from_slice(&bytes);
            Ok(Some(id))
        }
        _ => Ok(None),
    }
}

fn backup_paths_including(vault: &Path, extra: Option<&Path>) -> Result<Vec<PathBuf>, VaultError> {
    let mut paths = backup_paths(vault)?;
    let Some(extra) = extra.filter(|dir| dir.is_dir()) else {
        return Ok(paths);
    };
    if vault.parent().is_some_and(|parent| parent == extra) {
        return Ok(paths);
    }
    let Some(vault_name) = vault.file_name().and_then(|name| name.to_str()) else {
        return Ok(paths);
    };
    for entry in fs::read_dir(extra)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if is_backup_name(vault_name, &name) {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn backup_paths(vault: &Path) -> Result<Vec<PathBuf>, VaultError> {
    let Some(parent) = vault
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(Vec::new());
    };
    let Some(vault_name) = vault.file_name().and_then(|name| name.to_str()) else {
        return Ok(Vec::new());
    };
    let mut paths = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if is_backup_name(vault_name, &name) {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn is_backup_name(vault_name: &str, file_name: &str) -> bool {
    let rolling = format!("{vault_name}.bak.");
    let daily = format!("{vault_name}.daily.");
    if let Some(rest) = file_name.strip_prefix(&rolling) {
        return !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit());
    }
    file_name.strip_prefix(&daily).is_some_and(is_ymd)
}

#[cfg(test)]
thread_local! {
    static FAIL_ROTATION_VERIFY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn fail_next_rotation_verify() {
    FAIL_ROTATION_VERIFY.with(|flag| flag.set(true));
}

fn is_ymd(date: &str) -> bool {
    let bytes = date.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
}

/// Write a new 32-byte key file. The path is chosen by the caller and is not
/// stored in any vault.
///
/// # Errors
///
/// Returns [`VaultError::AlreadyExists`] when `path` is already present.
pub fn write_key_file(path: &Path) -> Result<SecretKey, VaultError> {
    if path.exists() {
        return Err(VaultError::AlreadyExists);
    }
    let key = generate_key_file()?;
    let tmp = sibling(path, ".tmp");
    let mut cleanup = RemoveFile::new(&tmp);
    {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(key.expose_secret())?;
        file.sync_all()?;
    }
    restrict(&tmp)?;
    fs::rename(&tmp, path)?;
    cleanup.disarm();
    restrict(path)?;
    sync_path(path)?;
    Ok(key)
}

fn close_conn(conn: Connection) -> Result<(), VaultError> {
    conn.close()
        .map_err(|(_, error)| VaultError::Database(error))
}

fn sync_path(path: &Path) -> Result<(), VaultError> {
    // `File::open` is read-only. Windows `FlushFileBuffers` rejects that handle,
    // so the flush is opened for write. The call does not change the bytes.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?
        .sync_all()?;
    sync_containing_dir(path)
}

/// Flush the directory entry that names `path`.
///
/// Unix can open the parent directory and `sync_all` it. Windows cannot open
/// a directory that way; the file's own `sync_all` is the durable step, and a
/// crash can still lose the directory entry until the OS writes metadata.
pub(crate) fn sync_containing_dir(path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn restrict(path: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

struct RemoveFile {
    path: PathBuf,
    armed: bool,
}

impl RemoveFile {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encode_recovery_key, recovery_last_group, CryptoError};
    use std::time::{Duration, UNIX_EPOCH};

    struct TmpDir(PathBuf);

    impl TmpDir {
        fn new() -> Self {
            let mut path = std::env::temp_dir();
            let nonce = random_key().expect("temp name");
            let mut name = String::from("vault-test-");
            for byte in nonce.expose_secret() {
                name.push_str(&format!("{byte:02x}"));
            }
            path.push(name);
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).expect("temp dir");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn params_if_allowed() -> Option<KdfParams> {
        let params = KdfParams::for_tests();
        params.validate().ok().map(|()| params)
    }

    fn file_hash(path: &Path) -> Vec<u8> {
        use sha2::Digest;
        match fs::read(path) {
            Ok(bytes) => sha2::Sha256::digest(bytes).to_vec(),
            // Windows will not read a byte range this process has locked.
            // The lock file stays empty and is not rewritten by a commit.
            Err(_) if file_name_ends_with(path, ".lock") => Vec::new(),
            Err(error) => panic!("read {}: {error}", path.display()),
        }
    }

    fn file_name_ends_with(path: &Path, suffix: &str) -> bool {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(suffix))
    }

    /// Name and hash of every file in `dir`, so a test can see any write.
    fn directory_snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut paths = fs::read_dir(dir)
            .expect("dir")
            .map(|entry| entry.expect("entry").path())
            .collect::<Vec<_>>();
        paths.sort();
        paths
            .into_iter()
            .map(|path| {
                (
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    file_hash(&path),
                )
            })
            .collect()
    }

    #[test]
    fn test_params_follow_the_build_floor() {
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let result = Vault::create(&path, b"password", None, &KdfParams::for_tests(), 5);
        if KdfParams::for_tests().validate().is_ok() {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(VaultError::Crypto(CryptoError::KdfParamsRejected))
            ));
        }
    }

    #[test]
    fn create_open_entry_attachment_and_lock() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [1u8; 16];
        let blob_id = [2u8; 16];
        let entry = b"entry-payload-lavender";
        let blob = b"attachment-payload-cedar";
        let recovery_text = {
            let (mut vault, recovery) =
                Vault::create(&path, b"correct-password", None, &params, 3).expect("create");
            vault
                .put_entry(&entry_id, entry, 1_700_000_000)
                .expect("put entry");
            vault.put_blob(&blob_id, blob).expect("put blob");
            let opened = vault.get_entry(&entry_id).expect("get entry");
            assert_eq!(opened.expose_secret(), entry);
            let stored = fs::read(&path).expect("db bytes");
            assert!(!stored.windows(entry.len()).any(|window| window == entry));
            assert!(!stored.windows(blob.len()).any(|window| window == blob));
            let text = encode_recovery_key(&recovery);
            vault.lock();
            text
        };

        let mut vault = Vault::open(&path, b"correct-password", None, 3).expect("open");
        assert_eq!(
            vault.get_entry(&entry_id).expect("entry").expose_secret(),
            entry
        );
        assert_eq!(
            vault.get_blob(&blob_id).expect("blob").expose_secret(),
            blob
        );
        assert!(matches!(
            Vault::open(&path, b"correct-password", None, 3),
            Err(VaultError::Locked)
        ));
        assert!(matches!(
            vault.get_entry(&[9u8; 16]),
            Err(VaultError::NotFound)
        ));
        vault.delete_blob(&blob_id).expect("delete blob");
        assert!(matches!(
            vault.get_blob(&blob_id),
            Err(VaultError::NotFound)
        ));
        vault.lock();

        assert!(matches!(
            Vault::open(&path, b"wrong-password", None, 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        let vault =
            Vault::open_with_recovery(&path, recovery_text.expose_secret(), 3).expect("recovery");
        assert_eq!(
            vault
                .get_entry(&entry_id)
                .expect("via recovery")
                .expose_secret(),
            entry
        );
    }

    #[test]
    fn tamper_and_swap_fail_and_future_versions_are_refused() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let id_a = [3u8; 16];
        let id_b = [4u8; 16];
        {
            let (mut vault, _) =
                Vault::create(&path, b"correct-password", None, &params, 2).expect("create");
            vault.put_entry(&id_a, b"alpha", 1).expect("a");
            vault.put_entry(&id_b, b"beta", 2).expect("b");
        }
        {
            let conn = Connection::open(&path).expect("raw");
            let mut ciphertext: Vec<u8> = conn
                .query_row(
                    "SELECT ciphertext FROM entries WHERE id = ?1",
                    params![id_a.as_slice()],
                    |row| row.get(0),
                )
                .expect("ciphertext");
            ciphertext[0] ^= 0xff;
            conn.execute(
                "UPDATE entries SET ciphertext = ?1 WHERE id = ?2",
                params![ciphertext, id_a.as_slice()],
            )
            .expect("tamper");
        }
        let vault = Vault::open(&path, b"correct-password", None, 2).expect("open");
        assert!(matches!(
            vault.get_entry(&id_a),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        assert_eq!(
            vault.get_entry(&id_b).expect("untampered").expose_secret(),
            b"beta"
        );
        drop(vault);

        {
            let conn = Connection::open(&path).expect("raw");
            let (nonce_a, cipher_a): (Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT nonce, ciphertext FROM entries WHERE id = ?1",
                    params![id_a.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("row a");
            let (nonce_b, cipher_b): (Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT nonce, ciphertext FROM entries WHERE id = ?1",
                    params![id_b.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("row b");
            conn.execute(
                "UPDATE entries SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
                params![nonce_b, cipher_b, id_a.as_slice()],
            )
            .expect("swap a");
            conn.execute(
                "UPDATE entries SET nonce = ?1, ciphertext = ?2 WHERE id = ?3",
                params![nonce_a, cipher_a, id_b.as_slice()],
            )
            .expect("swap b");
        }
        let vault = Vault::open(&path, b"correct-password", None, 2).expect("open swapped");
        assert!(matches!(
            vault.get_entry(&id_a),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        assert!(matches!(
            vault.get_entry(&id_b),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        drop(vault);
        {
            let conn = Connection::open(&path).expect("raw");
            conn.execute("UPDATE header SET format_version = 99 WHERE id = 1", [])
                .expect("version");
        }
        assert!(matches!(
            Vault::open(&path, b"correct-password", None, 2),
            Err(VaultError::UnsupportedVersion)
        ));
    }

    #[test]
    fn key_file_password_change_and_recovery_regeneration() {
        let Some(base) = params_if_allowed() else {
            return;
        };
        let params = base.with_key_file(true);
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let key_file = crate::generate_key_file().expect("key file");
        let entry_id = [5u8; 16];
        let (mut vault, recovery) = Vault::create(
            &path,
            b"correct-password",
            Some(key_file.expose_secret()),
            &params,
            3,
        )
        .expect("create");
        assert!(vault.key_file_required());
        vault
            .put_entry(&entry_id, b"kept-across-password-change", 10)
            .expect("entry");
        vault
            .change_password(
                b"correct-password",
                Some(key_file.expose_secret()),
                b"replacement-password",
            )
            .expect("change");
        let replacement = vault
            .begin_recovery_key_replacement()
            .expect("new recovery");
        let group = recovery_last_group(&replacement);
        vault
            .commit_recovery_key_replacement(group.expose_secret())
            .expect("save recovery");
        let old_text = encode_recovery_key(&recovery);
        let new_text = encode_recovery_key(&replacement);
        vault.lock();

        assert!(matches!(
            Vault::open(
                &path,
                b"correct-password",
                Some(key_file.expose_secret()),
                3
            ),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        assert!(matches!(
            Vault::open(&path, b"replacement-password", None, 3),
            Err(VaultError::Crypto(CryptoError::KeyFileRequired))
        ));
        let vault = Vault::open(
            &path,
            b"replacement-password",
            Some(key_file.expose_secret()),
            3,
        )
        .expect("new password");
        assert_eq!(
            vault
                .get_entry(&entry_id)
                .expect("still there")
                .expose_secret(),
            b"kept-across-password-change"
        );
        drop(vault);
        assert!(matches!(
            Vault::open_with_recovery(&path, old_text.expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        let vault =
            Vault::open_with_recovery(&path, new_text.expose_secret(), 3).expect("new recovery");
        assert_eq!(
            vault
                .get_entry(&entry_id)
                .expect("via new recovery")
                .expose_secret(),
            b"kept-across-password-change"
        );
    }

    #[test]
    fn rolling_backups_do_not_replace_the_daily_snapshot() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let id_a = [6u8; 16];
        let id_b = [7u8; 16];
        let daily = sibling(
            &path,
            &format!(".daily.{}", utc_date_stamp(SystemTime::now())),
        );
        let original = {
            let (mut vault, _) =
                Vault::create(&path, b"correct-password", None, &params, 3).expect("create");
            let original = file_hash(&daily);
            vault.put_entry(&id_a, b"first-edit", 1).expect("first");
            vault.put_entry(&id_b, b"second-edit", 2).expect("second");
            assert_eq!(file_hash(&daily), original);
            assert!(sibling(&path, ".bak.1").exists());
            assert!(sibling(&path, ".bak.2").exists());
            original
        };
        let again = Vault::open(&path, b"correct-password", None, 3).expect("reopen");
        assert_eq!(file_hash(&daily), original);
        drop(again);

        for day in 1..=8 {
            fs::write(
                sibling(&path, &format!(".daily.2020-01-{day:02}")),
                b"old-snapshot",
            )
            .expect("plant daily");
        }
        let _vault = Vault::open(&path, b"correct-password", None, 3).expect("prune");
        assert_eq!(file_hash(&daily), original);
        assert!(!sibling(&path, ".daily.2020-01-01").exists());
        assert!(!sibling(&path, ".daily.2020-01-02").exists());
        assert!(sibling(&path, ".daily.2020-01-03").exists());
        assert!(sibling(&path, ".daily.2020-01-08").exists());

        let after_first = Vault::open(&sibling(&path, ".bak.1"), b"correct-password", None, 0)
            .expect("open bak.1");
        assert_eq!(
            after_first
                .get_entry(&id_a)
                .expect("first kept")
                .expose_secret(),
            b"first-edit"
        );
        assert!(matches!(
            after_first.get_entry(&id_b),
            Err(VaultError::NotFound)
        ));
        drop(after_first);
        let original_db = Vault::open(&sibling(&path, ".bak.2"), b"correct-password", None, 0)
            .expect("open bak.2");
        assert!(matches!(
            original_db.get_entry(&id_a),
            Err(VaultError::NotFound)
        ));
    }

    #[test]
    fn backup_settings_follow_the_folder_and_a_missing_folder_still_saves() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let copies = dir.join("copies");
        fs::create_dir(&copies).expect("copies");
        let (mut vault, _) =
            Vault::create(&path, b"correct-password", None, &params, 3).expect("create");
        let status = vault.backup_status();
        assert!(status.enabled);
        assert!(status.directory.is_empty());
        assert_eq!(status.rolling_count, 3);
        assert_eq!(
            status.daily_count,
            u32::try_from(DAILY_SNAPSHOTS).unwrap_or(0)
        );

        vault.set_backup_directory(&copies).expect("folder");
        vault.put_entry(&[9u8; 16], b"moved", 1).expect("save");
        assert!(copies.join("vault.db.bak.1").exists());
        assert!(!sibling(&path, ".bak.1").exists());
        assert!(!vault.backup_status().path_missing);

        drop(vault);
        fs::remove_dir_all(&copies).expect("remove copies");
        let mut vault = Vault::open(&path, b"correct-password", None, 3).expect("reopen");
        assert!(vault.backup_status().path_missing);
        vault
            .put_entry(&[10u8; 16], b"kept", 2)
            .expect("save anyway");
        assert!(vault.backup_status().path_missing);
        assert_eq!(
            vault.get_entry(&[10u8; 16]).expect("kept").expose_secret(),
            b"kept"
        );

        fs::create_dir(&copies).expect("restore copies");
        vault
            .put_entry(&[11u8; 16], b"again", 3)
            .expect("save after restore");
        assert!(!vault.backup_status().path_missing);
        assert!(copies.join("vault.db.bak.1").exists());

        vault.set_backup_policy(false, 3, 7).expect("disable");
        assert!(vault.backup_status().show_disabled_notice);
        let before = copies.join("vault.db.bak.1");
        let hash = file_hash(&before);
        vault.put_entry(&[12u8; 16], b"silent", 4).expect("no copy");
        assert_eq!(file_hash(&before), hash);
        vault.dismiss_backup_notice().expect("dismiss");
        assert!(!vault.backup_status().show_disabled_notice);
        drop(vault);

        let mut vault = Vault::open(&path, b"correct-password", None, 3).expect("notice stays");
        assert!(!vault.backup_status().show_disabled_notice);
        assert!(!vault.backup_status().enabled);
        vault.set_backup_policy(true, 1, 7).expect("enable");
        vault.set_backup_policy(false, 1, 7).expect("disable again");
        assert!(vault.backup_status().show_disabled_notice);
        assert!(matches!(
            vault.set_backup_policy(true, 0, 0),
            Err(VaultError::BackupCount)
        ));
        assert!(matches!(
            vault.set_backup_directory(&path),
            Err(VaultError::BackupDirectory)
        ));
    }

    #[test]
    fn oversized_attachment_is_rejected_before_it_is_stored() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let (mut vault, _) =
            Vault::create(&path, b"correct-password", None, &params, 0).expect("create");
        let too_big = vec![0u8; MAX_ATTACHMENT_BYTES + 1];
        assert!(matches!(
            vault.put_blob(&[8u8; 16], &too_big),
            Err(VaultError::AttachmentTooLarge)
        ));
        assert!(matches!(
            vault.get_blob(&[8u8; 16]),
            Err(VaultError::NotFound)
        ));
        assert!(matches!(
            Vault::create(&path, b"correct-password", None, &params, 0),
            Err(VaultError::AlreadyExists)
        ));
        assert!(matches!(
            Vault::create(
                &dir.join("other.db"),
                b"correct-password",
                None,
                &params,
                MAX_BACKUP_COUNT + 1
            ),
            Err(VaultError::BackupCount)
        ));
    }

    #[test]
    fn utc_dates_match_the_civil_calendar() {
        assert_eq!(utc_date_stamp(UNIX_EPOCH), "1970-01-01");
        assert_eq!(
            utc_date_stamp(UNIX_EPOCH + Duration::from_secs(1_796_083_200)),
            "2026-12-01"
        );
    }

    #[test]
    fn key_file_bytes_are_not_stored_and_the_path_is_not_recorded() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let key_path = dir.join("not-stored-in-the-vault-KEYFILE");
        let key = write_key_file(&key_path).expect("write key file");
        assert_eq!(
            fs::read(&key_path).expect("read key file"),
            key.expose_secret()
        );
        let path = dir.join("vault.db");
        let (vault, _) = Vault::create(
            &path,
            b"correct-password",
            Some(key.expose_secret()),
            &params.with_key_file(true),
            0,
        )
        .expect("create");
        drop(vault);
        let database = fs::read(&path).expect("vault bytes");
        let marker = b"not-stored-in-the-vault-KEYFILE";
        assert!(!database
            .windows(marker.len())
            .any(|window| window == marker));
        assert!(!database
            .windows(key.expose_secret().len())
            .any(|window| window == key.expose_secret()));
    }

    #[test]
    fn rotation_leaves_old_backups_on_the_old_secrets() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [9u8; 16];
        let (mut vault, recovery) =
            Vault::create(&path, b"old-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&entry_id, b"still-in-the-backup", 1)
            .expect("entry");
        let new_recovery = vault
            .begin_password_and_data_key_rotation(
                b"old-password-value",
                None,
                b"new-password-value",
            )
            .expect("new recovery");
        let group = recovery_last_group(&new_recovery);
        vault
            .commit_password_and_data_key_rotation(group.expose_secret())
            .expect("rotate");
        vault.lock();

        let current = Vault::open(&path, b"new-password-value", None, 3).expect("new password");
        assert_eq!(
            current
                .get_entry(&entry_id)
                .expect("current")
                .expose_secret(),
            b"still-in-the-backup"
        );
        drop(current);
        assert!(matches!(
            Vault::open(&path, b"old-password-value", None, 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        assert!(matches!(
            Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        let current =
            Vault::open_with_recovery(&path, encode_recovery_key(&new_recovery).expose_secret(), 3)
                .expect("new recovery");
        assert_eq!(
            current
                .get_entry(&entry_id)
                .expect("via new recovery")
                .expose_secret(),
            b"still-in-the-backup"
        );
        drop(current);

        let backup = sibling(&path, ".bak.1");
        let old = Vault::open(&backup, b"old-password-value", None, 0).expect("old backup");
        assert_eq!(
            old.get_entry(&entry_id)
                .expect("backup entry")
                .expose_secret(),
            b"still-in-the-backup"
        );
        drop(old);
        let old =
            Vault::open_with_recovery(&backup, encode_recovery_key(&recovery).expose_secret(), 0)
                .expect("old recovery on backup");
        assert_eq!(
            old.get_entry(&entry_id)
                .expect("backup via recovery")
                .expose_secret(),
            b"still-in-the-backup"
        );
    }

    #[test]
    fn recovery_rotation_confirms_the_last_group_before_writing() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [13u8; 16];
        let (mut vault, recovery) =
            Vault::create(&path, b"same-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&entry_id, b"rotated-row", 2)
            .expect("entry");
        let before = directory_snapshot(path.parent().expect("parent"));

        let missing = vault
            .commit_recovery_key_rotation("AAAA")
            .expect_err("nothing is waiting");
        assert!(matches!(missing, VaultError::NoPendingRotation));
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "a commit with no pending key must not write"
        );

        let new_recovery = vault
            .begin_recovery_key_rotation(b"same-password-value", None)
            .expect("generate");
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "generating the recovery key must not write"
        );

        let last_group = recovery_last_group(&new_recovery);
        let mut wrong = last_group.expose_secret().to_string();
        let flipped = if wrong.starts_with('A') { 'B' } else { 'A' };
        wrong.replace_range(..1, &flipped.to_string());
        let rejected = vault
            .commit_recovery_key_rotation(&wrong)
            .expect_err("wrong group");
        assert!(matches!(rejected, VaultError::Confirmation));
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "a wrong last group must not write"
        );

        vault
            .commit_recovery_key_rotation(last_group.expose_secret())
            .expect("confirmed");
        assert_ne!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "confirmation is what starts the write"
        );
        vault.lock();

        assert!(matches!(
            Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        Vault::open_with_recovery(&path, encode_recovery_key(&new_recovery).expose_secret(), 3)
            .expect("confirmed key opens the file");
    }

    #[test]
    fn password_rotation_confirms_the_last_group_before_writing() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [14u8; 16];
        let (mut vault, recovery) =
            Vault::create(&path, b"old-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&entry_id, b"password-row", 2)
            .expect("entry");
        let before = directory_snapshot(path.parent().expect("parent"));

        let missing = vault
            .commit_password_and_data_key_rotation("AAAA")
            .expect_err("nothing is waiting");
        assert!(matches!(missing, VaultError::NoPendingRotation));
        assert_eq!(directory_snapshot(path.parent().expect("parent")), before);

        let new_recovery = vault
            .begin_password_and_data_key_rotation(
                b"old-password-value",
                None,
                b"new-password-value",
            )
            .expect("generate");
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "generating the recovery key must not write"
        );
        let last_group = recovery_last_group(&new_recovery);
        let mut wrong = last_group.expose_secret().to_string();
        let flipped = if wrong.starts_with('A') { 'B' } else { 'A' };
        wrong.replace_range(..1, &flipped.to_string());
        let rejected = vault
            .commit_password_and_data_key_rotation(&wrong)
            .expect_err("wrong group");
        assert!(matches!(rejected, VaultError::Confirmation));
        assert!(matches!(
            vault.delete_backups_from_before_last_rotation(),
            Err(VaultError::NoRotation)
        ));
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "a wrong last group must not write"
        );
        vault.lock();

        let vault = Vault::open(&path, b"old-password-value", None, 3).expect("still old");
        assert_eq!(
            vault.get_entry(&entry_id).expect("row").expose_secret(),
            b"password-row"
        );
        vault.lock();
        Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3)
            .expect("old recovery still opens")
            .lock();

        let mut vault = Vault::open(&path, b"old-password-value", None, 3).expect("reopen");
        assert_eq!(directory_snapshot(path.parent().expect("parent")), before);
        let new_recovery = vault
            .begin_password_and_data_key_rotation(
                b"old-password-value",
                None,
                b"new-password-value",
            )
            .expect("generate again");
        let last_group = recovery_last_group(&new_recovery);
        vault
            .commit_password_and_data_key_rotation(last_group.expose_secret())
            .expect("confirmed");
        assert_ne!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "confirmation is what starts the write"
        );
        assert!(
            vault
                .delete_backups_from_before_last_rotation()
                .expect("cleanup is offered only after commit")
                >= 1
        );
        vault.lock();

        assert!(matches!(
            Vault::open(&path, b"old-password-value", None, 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        let current = Vault::open(&path, b"new-password-value", None, 3).expect("new password");
        assert_eq!(
            current.get_entry(&entry_id).expect("row").expose_secret(),
            b"password-row"
        );
        drop(current);
        assert!(matches!(
            Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        Vault::open_with_recovery(&path, encode_recovery_key(&new_recovery).expose_secret(), 3)
            .expect("confirmed key opens the file");
    }

    #[test]
    fn recovery_replacement_confirms_the_last_group_before_writing() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [15u8; 16];
        let (mut vault, recovery) =
            Vault::create(&path, b"same-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&entry_id, b"replacement-row", 2)
            .expect("entry");
        let before = directory_snapshot(path.parent().expect("parent"));

        let missing = vault
            .commit_recovery_key_replacement("AAAA")
            .expect_err("nothing is waiting");
        assert!(matches!(missing, VaultError::NoPendingRotation));
        assert_eq!(directory_snapshot(path.parent().expect("parent")), before);

        let new_recovery = vault.begin_recovery_key_replacement().expect("generate");
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "generating the recovery key must not write"
        );
        let last_group = recovery_last_group(&new_recovery);
        let mut wrong = last_group.expose_secret().to_string();
        let flipped = if wrong.starts_with('A') { 'B' } else { 'A' };
        wrong.replace_range(..1, &flipped.to_string());
        let rejected = vault
            .commit_recovery_key_replacement(&wrong)
            .expect_err("wrong group");
        assert!(matches!(rejected, VaultError::Confirmation));
        assert_eq!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "a wrong last group must not write"
        );
        vault.lock();

        Vault::open(&path, b"same-password-value", None, 3)
            .expect("password unchanged")
            .lock();
        Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3)
            .expect("old recovery still opens")
            .lock();

        let mut vault = Vault::open(&path, b"same-password-value", None, 3).expect("reopen");
        assert_eq!(directory_snapshot(path.parent().expect("parent")), before);
        let new_recovery = vault
            .begin_recovery_key_replacement()
            .expect("generate again");
        let last_group = recovery_last_group(&new_recovery);
        vault
            .commit_recovery_key_replacement(last_group.expose_secret())
            .expect("confirmed");
        assert_ne!(
            directory_snapshot(path.parent().expect("parent")),
            before,
            "confirmation is what starts the write"
        );
        assert!(matches!(
            vault.delete_backups_from_before_last_rotation(),
            Err(VaultError::NoRotation)
        ));
        vault.lock();

        let current = Vault::open(&path, b"same-password-value", None, 3).expect("password");
        assert_eq!(
            current.get_entry(&entry_id).expect("row").expose_secret(),
            b"replacement-row"
        );
        drop(current);
        assert!(matches!(
            Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        Vault::open_with_recovery(&path, encode_recovery_key(&new_recovery).expose_secret(), 3)
            .expect("confirmed key opens the file");
    }

    #[test]
    fn recovery_rotation_keeps_the_password_and_retires_the_old_key() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [10u8; 16];
        let (mut vault, recovery) =
            Vault::create(&path, b"same-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&entry_id, b"rotated-row", 2)
            .expect("entry");
        let new_recovery = vault
            .begin_recovery_key_rotation(b"same-password-value", None)
            .expect("new recovery");
        let last_group = recovery_last_group(&new_recovery);
        vault
            .commit_recovery_key_rotation(last_group.expose_secret())
            .expect("rotate recovery");
        vault.lock();

        let current = Vault::open(&path, b"same-password-value", None, 3).expect("password");
        assert_eq!(
            current
                .get_entry(&entry_id)
                .expect("current")
                .expose_secret(),
            b"rotated-row"
        );
        drop(current);
        assert!(matches!(
            Vault::open_with_recovery(&path, encode_recovery_key(&recovery).expose_secret(), 3),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        Vault::open_with_recovery(&path, encode_recovery_key(&new_recovery).expose_secret(), 3)
            .expect("new recovery");
        Vault::open_with_recovery(
            &sibling(&path, ".bak.1"),
            encode_recovery_key(&recovery).expose_secret(),
            0,
        )
        .expect("old recovery still opens the backup");
    }

    /// Full round trip with the production Argon2id parameters (128 MiB, 3 iterations, 4 lanes).
    ///
    /// ```text
    /// cargo test --manifest-path src-tauri/Cargo.toml -- --ignored production_kdf_round_trip
    /// ```
    #[test]
    #[ignore]
    fn production_kdf_round_trip() {
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [11u8; 16];
        let blob_id = [12u8; 16];
        let (mut vault, recovery) = Vault::create(
            &path,
            b"production-password",
            None,
            &KdfParams::production(),
            1,
        )
        .expect("create");
        vault
            .put_entry(&entry_id, b"production-entry", 1)
            .expect("entry");
        vault.put_blob(&blob_id, b"production-blob").expect("blob");
        let text = encode_recovery_key(&recovery);
        vault.lock();

        let vault = Vault::open(&path, b"production-password", None, 1).expect("open");
        assert_eq!(
            vault.get_entry(&entry_id).expect("entry").expose_secret(),
            b"production-entry"
        );
        assert_eq!(
            vault.get_blob(&blob_id).expect("blob").expose_secret(),
            b"production-blob"
        );
        drop(vault);
        let vault = Vault::open_with_recovery(&path, text.expose_secret(), 1).expect("recovery");
        assert_eq!(
            vault
                .get_entry(&entry_id)
                .expect("via recovery")
                .expose_secret(),
            b"production-entry"
        );
    }

    #[test]
    fn a_failed_rotation_does_not_commit() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let entry_id = [4u8; 16];
        let (mut vault, _) =
            Vault::create(&path, b"old-password-value", None, &params, 1).expect("create");
        vault.put_entry(&entry_id, b"kept", 1).expect("entry");
        let pending = vault
            .begin_password_and_data_key_rotation(
                b"old-password-value",
                None,
                b"new-password-value",
            )
            .expect("begin");
        fail_next_rotation_verify();
        let group = recovery_last_group(&pending);
        assert!(matches!(
            vault.commit_password_and_data_key_rotation(group.expose_secret()),
            Err(VaultError::Corrupt)
        ));
        assert_eq!(
            vault
                .get_entry(&entry_id)
                .expect("still old")
                .expose_secret(),
            b"kept"
        );
        assert!(matches!(
            vault.delete_backups_from_before_last_rotation(),
            Err(VaultError::NoRotation)
        ));
    }

    #[test]
    fn deleting_pre_rotation_backups_keeps_later_snapshots() {
        let Some(params) = params_if_allowed() else {
            return;
        };
        let dir = TmpDir::new();
        let path = dir.join("vault.db");
        let first = [5u8; 16];
        let second = [6u8; 16];
        let (mut vault, _) =
            Vault::create(&path, b"old-password-value", None, &params, 3).expect("create");
        vault
            .put_entry(&first, b"before-rotation", 1)
            .expect("entry");
        let pending = vault
            .begin_password_and_data_key_rotation(
                b"old-password-value",
                None,
                b"new-password-value",
            )
            .expect("begin");
        let group = recovery_last_group(&pending);
        vault
            .commit_password_and_data_key_rotation(group.expose_secret())
            .expect("rotate");
        vault
            .put_entry(&second, b"after-rotation", 2)
            .expect("later edit");
        let removed = vault
            .delete_backups_from_before_last_rotation()
            .expect("delete old snapshots");
        assert!(removed >= 1);
        assert!(sibling(&path, ".bak.1").exists());
        let daily = sibling(
            &path,
            &format!(".daily.{}", utc_date_stamp(SystemTime::now())),
        );
        assert!(!daily.exists());
        let backup = Vault::open(&sibling(&path, ".bak.1"), b"new-password-value", None, 0)
            .expect("post-rotation snapshot");
        assert_eq!(
            backup.get_entry(&first).expect("kept").expose_secret(),
            b"before-rotation"
        );
        assert!(matches!(
            backup.get_entry(&second),
            Err(VaultError::NotFound)
        ));
        let exported = dir.join("export.db");
        let recovery = vault
            .export_encrypted(&exported, b"export-password", &params)
            .expect("export");
        drop(vault);
        assert!(matches!(
            Vault::open(&exported, b"new-password-value", None, 0),
            Err(VaultError::Crypto(CryptoError::Authentication))
        ));
        let copy = Vault::open(&exported, b"export-password", None, 0).expect("exported");
        assert_eq!(
            copy.get_entry(&first).expect("copied").expose_secret(),
            b"before-rotation"
        );
        drop(copy);
        Vault::open_with_recovery(&exported, encode_recovery_key(&recovery).expose_secret(), 0)
            .expect("export recovery");
    }
}
