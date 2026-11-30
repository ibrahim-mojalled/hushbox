//! Encrypted SQLite vault.
//!
//! The database stores only nonces, ciphertext, and a few integers. Entry
//! names and attachment bytes live inside the ciphertext. A lock file beside
//! the vault uses an OS advisory lock so a second process cannot open it.
//! There is no socket.
//!
//! # Backups
//!
//! Before each change, SQLite's online backup API copies the committed file
//! into `name.bak.1`, shifting the older copies up to `name.bak.N`. The first
//! successful open of a UTC day also writes `name.daily`. Later edits do not
//! replace that daily file.
//!
//! A committed change cannot be undone except by restoring one of those files
//! by hand. Replacing the vault file with an older copy is not detected:
//! per-row authentication does not cover whole-file rollback.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;

use crate::crypto::{
    blob_aad, decode_recovery_key, decrypt, derive_kek, encrypt, entry_aad, generate_recovery_key,
    master_wrap_aad, random_key, random_salt, recovery_wrap_aad, unwrap_key, wrap_key, CryptoError,
    KdfParams, Sealed, SecretKey, FORMAT_VERSION, NONCE_LEN, SALT_LEN,
};

/// Default number of rolling backups kept beside the vault.
pub const DEFAULT_BACKUP_COUNT: u32 = 5;

/// Largest rolling-backup count that will be accepted.
pub const MAX_BACKUP_COUNT: u32 = 25;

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
    #[error("the vault file could not be read or written")]
    Io(#[from] io::Error),
    /// SQLite rejected a statement or the file is not a database.
    #[error("the vault database is not usable")]
    Database(#[from] rusqlite::Error),
    /// Another process holds the lock file.
    #[error("the vault is already open in another process")]
    Locked,
    /// `format_version` is not a version this build can migrate.
    #[error("this vault uses a format this version of Vault cannot open")]
    UnsupportedVersion,
    /// The header or a row is the wrong shape to decrypt.
    #[error("the vault file is damaged")]
    Corrupt,
    /// The caller asked to delete or read an id that is not stored.
    #[error("that item was not found")]
    NotFound,
    /// Plaintext is larger than [`MAX_ATTACHMENT_BYTES`].
    #[error("the attachment is larger than 10 MiB")]
    AttachmentTooLarge,
    /// [`Vault::create`] was pointed at a path that already exists.
    #[error("the vault file already exists")]
    AlreadyExists,
    /// The requested rolling-backup count is above [`MAX_BACKUP_COUNT`].
    #[error("the backup count is too large")]
    BackupCount,
}

/// An open vault. Dropping it zeroizes the data key, closes the database, and
/// releases the lock file.
pub struct Vault {
    /// Kept open so the OS holds the advisory lock until this value is dropped.
    #[allow(dead_code)]
    lock_file: File,
    path: PathBuf,
    backup_count: u32,
    key_file_required: bool,
    conn: Connection,
    data_key: SecretKey,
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
        let tmp = sibling(path, ".tmp");
        let mut cleanup = RemoveFile::new(&tmp);
        let conn = Connection::open(&tmp)?;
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
        sync_path(&tmp)?;
        fs::rename(&tmp, path)?;
        cleanup.disarm();
        restrict(path)?;
        sync_path(path)?;

        let conn = Connection::open(path)?;
        configure(&conn)?;
        let vault = Self {
            lock_file,
            path: path.to_path_buf(),
            backup_count,
            key_file_required: params.key_file_required(),
            conn,
            data_key,
        };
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
        let old_kek = derive_kek(current, key_file, &header.salt, &header.params)?;
        let opened = unwrap_key(&old_kek, &header.master, &master_wrap_aad(header.version))?;
        if opened
            .expose_secret()
            .ct_eq(self.data_key.expose_secret())
            .unwrap_u8()
            != 1
        {
            return Err(VaultError::Crypto(CryptoError::Authentication));
        }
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

    /// Replace the recovery wrap and return the new recovery key.
    ///
    /// # Errors
    ///
    /// Returns an error when the backup or the header write fails.
    pub fn regenerate_recovery_key(&mut self) -> Result<SecretKey, VaultError> {
        let recovery_key = generate_recovery_key()?;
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
        let vault = Self {
            lock_file: self_open.lock_file,
            path: self_open.path,
            backup_count: self_open.backup_count,
            key_file_required,
            conn: self_open.conn,
            data_key,
        };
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

    fn rotate_backups(&self) -> Result<(), VaultError> {
        if self.backup_count == 0 {
            return Ok(());
        }
        let _ = fs::remove_file(sibling(&self.path, &format!(".bak.{}", self.backup_count)));
        for index in (1..self.backup_count).rev() {
            let from = sibling(&self.path, &format!(".bak.{index}"));
            let to = sibling(&self.path, &format!(".bak.{}", index + 1));
            if from.exists() {
                fs::rename(&from, &to)?;
            }
        }
        snapshot(&self.conn, &sibling(&self.path, ".bak.1"))
    }

    fn refresh_daily(&self) -> Result<(), VaultError> {
        let dest = sibling(&self.path, ".daily");
        if same_utc_day(&dest) {
            return Ok(());
        }
        snapshot(&self.conn, &dest)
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
    sync_path(&tmp)?;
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
        .unwrap_or_else(|| std::ffi::OsStr::new("vault"))
        .to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn same_utc_day(path: &Path) -> bool {
    let Ok(modified) = fs::metadata(path).and_then(|meta| meta.modified()) else {
        return false;
    };
    utc_day(modified) == utc_day(SystemTime::now())
}

fn utc_day(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() / 86_400)
        .unwrap_or(0)
}

fn close_conn(conn: Connection) -> Result<(), VaultError> {
    conn.close()
        .map_err(|(_, error)| VaultError::Database(error))
}

fn sync_path(path: &Path) -> Result<(), VaultError> {
    File::open(path)?.sync_all()?;
    #[cfg(unix)]
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        File::open(parent)?.sync_all()?;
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
    use crate::crypto::{encode_recovery_key, CryptoError};
    use std::time::Duration;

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
        let bytes = fs::read(path).expect("read");
        sha2::Sha256::digest(bytes).to_vec()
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
        let replacement = vault.regenerate_recovery_key().expect("new recovery");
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
        let daily = sibling(&path, ".daily");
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

        let file = OpenOptions::new().write(true).open(&daily).expect("daily");
        file.set_modified(SystemTime::now() - Duration::from_secs(86_400 * 2))
            .expect("age");
        drop(file);
        let _vault = Vault::open(&path, b"correct-password", None, 3).expect("refresh");
        assert_ne!(file_hash(&daily), original);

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
}
