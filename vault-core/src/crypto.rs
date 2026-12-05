//! Argon2id key derivation and XChaCha20-Poly1305 encryption.
//!
//! # Key hierarchy
//!
//! A random 256-bit data key encrypts every entry and attachment. A key
//! encryption key derived from the master password wraps one copy. A random
//! 256-bit recovery key wraps a second copy directly: that key already has
//! full entropy, so it is not passed through Argon2. Changing the master
//! password can re-wrap the same data key, or rotate the data key and
//! re-encrypt every row.
//!
//! # Key file
//!
//! An optional key file is hashed with [`KEY_FILE_HASH_DOMAIN`] and a length
//! prefix to 32 bytes, then used as the Argon2 secret (`K` in RFC 9106). It
//! is not concatenated onto the password. [`KdfParams::key_file_required`] is
//! the only trace in the header. The path is not stored. The recovery wrap
//! does not use the key file, so the recovery key bypasses it.
//!
//! # What AEAD does not cover
//!
//! Associated data binds a ciphertext to its row id and format version. It
//! does not bind a database generation. Replacing the whole vault file with
//! an older copy (a rollback) is not something per-row authentication can
//! detect.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::rngs::SysRng;
use rand::TryRng;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice, SecretString};
use sha2::{Digest, Sha256};
use std::convert::TryFrom;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Vault file format this crate writes.
pub const FORMAT_VERSION: u32 = 1;

/// Data-key and key-encryption-key length, in bytes.
pub const KEY_LEN: usize = 32;

/// Argon2 salt length, in bytes.
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 nonce length, in bytes.
pub const NONCE_LEN: usize = 24;

/// Poly1305 tag length, in bytes.
pub const TAG_LEN: usize = 16;

/// Generated key-file length, in bytes.
pub const KEY_FILE_LEN: usize = 32;

/// Minimum accepted key-file length, in bytes.
pub const KEY_FILE_MIN_LEN: usize = 16;

/// Maximum accepted key-file length, in bytes.
pub const KEY_FILE_MAX_LEN: usize = 1024 * 1024;

/// Domain string mixed into the key-file hash before Argon2 sees it.
pub const KEY_FILE_HASH_DOMAIN: &[u8] = b"vault.keyfile.v1\0";

/// Maximum master-password length accepted by the KDF, in bytes.
pub const PASSWORD_MAX_LEN: usize = 1024;

/// Lowest memory cost a release build will derive or open, in KiB (128 MiB).
pub const KDF_MEMORY_KIB_MIN_RELEASE: u32 = 128 * 1024;

/// Highest memory cost that will be honored, in KiB (1 GiB).
pub const KDF_MEMORY_KIB_MAX: u32 = 1024 * 1024;

/// Lowest iteration count a release build will derive or open.
pub const KDF_ITERATIONS_MIN_RELEASE: u32 = 3;

/// Highest iteration count that will be honored.
pub const KDF_ITERATIONS_MAX: u32 = 32;

/// Lowest Argon2 lane count that will be honored.
pub const KDF_PARALLELISM_MIN: u32 = 1;

/// Highest Argon2 lane count that will be honored.
pub const KDF_PARALLELISM_MAX: u32 = 16;

const KDF_MEMORY_KIB_MIN_DEV: u32 = 8;
const KDF_ITERATIONS_MIN_DEV: u32 = 1;
const RECOVERY_CHECKSUM_LEN: usize = 5;
const RECOVERY_KEY_CHARS: usize = 52;
const RECOVERY_BODY_CHARS: usize = 60;
/// Domain separation for the recovery-key checksum. Not a vault secret.
const RECOVERY_CHECKSUM_DOMAIN: &[u8] = b"vault.recovery.checksum.v1\0";

const AAD_MASTER: &[u8] = b"vault.wrap.master.v1\0";
const AAD_RECOVERY: &[u8] = b"vault.wrap.recovery.v1\0";
const AAD_ENTRY: &[u8] = b"vault.entry.v1\0";
const AAD_BLOB: &[u8] = b"vault.blob.v1\0";

/// A 256-bit key inside a [`SecretBox`]. The bytes are zeroized on drop.
pub type SecretKey = SecretBox<[u8; KEY_LEN]>;

/// Error returned by vault cryptography.
///
/// Messages name the failure class only. They never include passwords, keys,
/// nonces, or plaintext.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Argon2 could not produce a key.
    #[error("key derivation failed")]
    KeyDerivation,
    /// Memory, iteration, or lane parameters are outside the allowed range.
    #[error("key derivation parameters are not allowed")]
    KdfParamsRejected,
    /// The header says a key file is required and none was provided.
    #[error("a key file is required")]
    KeyFileRequired,
    /// A key file was provided for a vault that does not use one.
    #[error("this vault does not use a key file")]
    KeyFileUnexpected,
    /// The key file is shorter than 16 bytes or larger than 1 MiB.
    #[error("the key file size is not allowed")]
    KeyFileSize,
    /// The ciphertext, nonce, or associated data did not authenticate.
    ///
    /// A wrong master password surfaces as this error. So does a tampered
    /// header. Callers must not try to tell those cases apart.
    #[error("decryption failed")]
    Authentication,
    /// The operating system random number generator failed.
    #[error("the system random number generator failed")]
    Randomness,
    /// The recovery key text is malformed or its checksum does not match.
    #[error("the recovery key is not valid")]
    RecoveryKey,
    /// The password was empty or longer than [`PASSWORD_MAX_LEN`].
    #[error("the password is empty or too long")]
    Password,
}

/// Argon2id parameters stored in the vault header.
///
/// Release builds reject parameters below [`KDF_MEMORY_KIB_MIN_RELEASE`] and
/// [`KDF_ITERATIONS_MIN_RELEASE`]. Debug and test builds accept cheaper
/// parameters so the suite does not spend 128 MiB on every case. The cheap
/// preset is not constructable through [`KdfParams::try_new`] in a release build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    key_file_required: bool,
}

impl KdfParams {
    /// Parameters for a new vault: 128 MiB, 3 iterations, 4 lanes, no key file.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            memory_kib: KDF_MEMORY_KIB_MIN_RELEASE,
            iterations: KDF_ITERATIONS_MIN_RELEASE,
            parallelism: 4,
            key_file_required: false,
        }
    }

    /// Cheap parameters for tests and debug builds.
    ///
    /// This function is absent from release builds. [`KdfParams::try_new`] and
    /// [`derive_kek`] still reject these values when `debug_assertions` is off,
    /// including `cargo test --release`.
    #[cfg(any(test, debug_assertions))]
    #[must_use]
    pub const fn for_tests() -> Self {
        Self {
            memory_kib: 32,
            iterations: KDF_ITERATIONS_MIN_DEV,
            parallelism: 1,
            key_file_required: false,
        }
    }

    /// Build parameters read from a vault header.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KdfParamsRejected`] when the values are outside
    /// the bounds of this build.
    pub const fn try_new(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        key_file_required: bool,
    ) -> Result<Self, CryptoError> {
        let params = Self {
            memory_kib,
            iterations,
            parallelism,
            key_file_required,
        };
        match params.validate() {
            Ok(()) => Ok(params),
            Err(error) => Err(error),
        }
    }

    /// Set whether unlock requires a key file. Numeric costs are unchanged.
    #[must_use]
    pub const fn with_key_file(mut self, required: bool) -> Self {
        self.key_file_required = required;
        self
    }

    /// Argon2 memory cost, in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Argon2 iteration count.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Argon2 lane count.
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }

    /// Header flag: unlock must present a key file.
    #[must_use]
    pub const fn key_file_required(&self) -> bool {
        self.key_file_required
    }

    /// Check parameters against the bounds compiled into this build.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KdfParamsRejected`] when a bound is missed.
    pub const fn validate(&self) -> Result<(), CryptoError> {
        if cfg!(debug_assertions) {
            self.validate_for_development()
        } else {
            self.validate_for_release()
        }
    }

    /// Check the release floor, including from a debug build.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::KdfParamsRejected`] when a release bound is missed.
    pub const fn validate_for_release(&self) -> Result<(), CryptoError> {
        self.check_bounds(KDF_MEMORY_KIB_MIN_RELEASE, KDF_ITERATIONS_MIN_RELEASE)
    }

    const fn validate_for_development(&self) -> Result<(), CryptoError> {
        self.check_bounds(KDF_MEMORY_KIB_MIN_DEV, KDF_ITERATIONS_MIN_DEV)
    }

    const fn check_bounds(&self, min_memory: u32, min_iterations: u32) -> Result<(), CryptoError> {
        if self.parallelism < KDF_PARALLELISM_MIN || self.parallelism > KDF_PARALLELISM_MAX {
            return Err(CryptoError::KdfParamsRejected);
        }
        let lane_floor = 8 * self.parallelism;
        let memory_floor = if min_memory > lane_floor {
            min_memory
        } else {
            lane_floor
        };
        if self.memory_kib < memory_floor || self.memory_kib > KDF_MEMORY_KIB_MAX {
            return Err(CryptoError::KdfParamsRejected);
        }
        if self.iterations < min_iterations || self.iterations > KDF_ITERATIONS_MAX {
            return Err(CryptoError::KdfParamsRejected);
        }
        Ok(())
    }
}

/// A ciphertext and the nonce that encrypted it.
///
/// The authentication tag is the last [`TAG_LEN`] bytes of `ciphertext`.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Unique 24-byte nonce. Never reused with the same key.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext with the Poly1305 tag appended.
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Sealed")
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Derive the 32-byte key that wraps the data key.
///
/// `key_file` is the raw file bytes. When [`KdfParams::key_file_required`] is
/// set, those bytes are hashed with [`KEY_FILE_HASH_DOMAIN`] to 32 bytes and
/// that digest is the Argon2 secret. The file must be absent otherwise.
///
/// # Errors
///
/// Returns an error when the password, key file, or parameters are rejected,
/// or when Argon2 fails.
pub fn derive_kek(
    password: &[u8],
    key_file: Option<&[u8]>,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    derive_kek_inner(password, key_file, salt, params)
}

fn derive_kek_inner(
    password: &[u8],
    key_file: Option<&[u8]>,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<SecretKey, CryptoError> {
    params.validate_for_development()?;
    check_password(password)?;
    check_key_file(params, key_file)?;

    let built = Params::new(
        params.memory_kib(),
        params.iterations(),
        params.parallelism(),
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::KdfParamsRejected)?;

    let mut output = SecretBox::<[u8; KEY_LEN]>::default();
    let derived = match key_file {
        Some(raw) => {
            let secret = key_file_secret(raw);
            let ctx = Argon2::new_with_secret(
                secret.as_slice(),
                Algorithm::Argon2id,
                Version::V0x13,
                built,
            )
            .map_err(|_| CryptoError::KeyDerivation)?;
            ctx.hash_password_into(password, salt, &mut output.expose_secret_mut()[..])
        }
        None => {
            let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, built);
            ctx.hash_password_into(password, salt, &mut output.expose_secret_mut()[..])
        }
    };
    derived.map_err(|_| CryptoError::KeyDerivation)?;
    Ok(output)
}

fn check_password(password: &[u8]) -> Result<(), CryptoError> {
    if password.is_empty() || password.len() > PASSWORD_MAX_LEN {
        Err(CryptoError::Password)
    } else {
        Ok(())
    }
}

/// Reject an empty password or one past [`PASSWORD_MAX_LEN`], without deriving a key.
pub(crate) fn accept_password(password: &[u8]) -> Result<(), CryptoError> {
    check_password(password)
}

/// SHA-256(domain || u64-le length || bytes), used as the Argon2 secret.
///
/// The length is always 8 bytes. Files longer than [`KEY_FILE_MAX_LEN`] are
/// rejected before this runs.
fn key_file_secret(key_file: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut hasher = Sha256::new();
    hasher.update(KEY_FILE_HASH_DOMAIN);
    hasher.update((key_file.len() as u64).to_le_bytes());
    hasher.update(key_file);
    let digest = hasher.finalize();
    let mut secret = Zeroizing::new([0u8; KEY_LEN]);
    secret.copy_from_slice(&digest);
    secret
}

fn check_key_file(params: &KdfParams, key_file: Option<&[u8]>) -> Result<(), CryptoError> {
    match (params.key_file_required(), key_file) {
        (true, None) => Err(CryptoError::KeyFileRequired),
        (false, Some(_)) => Err(CryptoError::KeyFileUnexpected),
        (true, Some(bytes)) if bytes.len() < KEY_FILE_MIN_LEN || bytes.len() > KEY_FILE_MAX_LEN => {
            Err(CryptoError::KeyFileSize)
        }
        (true, Some(_)) | (false, None) => Ok(()),
    }
}

/// Fill `dest` from the operating system CSPRNG.
pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    SysRng
        .try_fill_bytes(dest)
        .map_err(|_| CryptoError::Randomness)
}

/// Generate a 256-bit data key or recovery key.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] when the operating system generator fails.
pub fn random_key() -> Result<SecretKey, CryptoError> {
    let mut key = SecretBox::<[u8; KEY_LEN]>::default();
    fill_random(&mut key.expose_secret_mut()[..])?;
    Ok(key)
}

/// Generate the 16-byte Argon2 salt stored in the header.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] when the operating system generator fails.
pub fn random_salt() -> Result<[u8; SALT_LEN], CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}

/// Generate the 32-byte key file the user stores outside the vault.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] when the operating system generator fails.
pub fn generate_key_file() -> Result<SecretKey, CryptoError> {
    random_key()
}

/// Generate the recovery key. Show [`encode_recovery_key`] once, then discard the text.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] when the operating system generator fails.
pub fn generate_recovery_key() -> Result<SecretKey, CryptoError> {
    random_key()
}

/// Encrypt `plaintext`, binding it to `aad`. The nonce comes from the OS CSPRNG.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] or [`CryptoError::Authentication`].
pub fn encrypt(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let xnonce = owned_xnonce(&nonce)?;
    let ciphertext = xchacha(key)?
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)?;
    Ok(Sealed { nonce, ciphertext })
}

/// Decrypt a sealed payload. The same `aad` used at encryption is required.
///
/// # Errors
///
/// Returns [`CryptoError::Authentication`] when the tag check fails.
pub fn decrypt(
    key: &SecretKey,
    sealed: &Sealed,
    aad: &[u8],
) -> Result<SecretSlice<u8>, CryptoError> {
    if sealed.ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Authentication);
    }
    let xnonce = owned_xnonce(&sealed.nonce)?;
    let plaintext = xchacha(key)?
        .decrypt(
            &xnonce,
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)?;
    Ok(SecretSlice::from(plaintext))
}

/// Wrap a data key under a key-encryption key.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] or [`CryptoError::Authentication`].
pub fn wrap_key(kek: &SecretKey, data_key: &SecretKey, aad: &[u8]) -> Result<Sealed, CryptoError> {
    encrypt(kek, data_key.expose_secret(), aad)
}

/// Unwrap a data key. Failure is an authentication error for both a wrong
/// password and a tampered wrap.
///
/// # Errors
///
/// Returns [`CryptoError::Authentication`] when the wrap does not open or the
/// plaintext is not a 32-byte key.
pub fn unwrap_key(kek: &SecretKey, sealed: &Sealed, aad: &[u8]) -> Result<SecretKey, CryptoError> {
    let plaintext = decrypt(kek, sealed, aad)?;
    let bytes = plaintext.expose_secret();
    if bytes.len() != KEY_LEN {
        return Err(CryptoError::Authentication);
    }
    let mut key = SecretBox::<[u8; KEY_LEN]>::default();
    key.expose_secret_mut().copy_from_slice(bytes);
    Ok(key)
}

/// Unwrap a data key with `old_kek` and wrap it again with `new_kek`.
///
/// The data key does not change. Password changes call this with the master
/// wrap's associated data.
///
/// # Errors
///
/// Returns [`CryptoError::Authentication`] when `old_kek` does not open the wrap.
pub fn rewrap_key(
    sealed: &Sealed,
    old_kek: &SecretKey,
    new_kek: &SecretKey,
    aad: &[u8],
) -> Result<Sealed, CryptoError> {
    let data_key = unwrap_key(old_kek, sealed, aad)?;
    wrap_key(new_kek, &data_key, aad)
}

fn xchacha(key: &SecretKey) -> Result<XChaCha20Poly1305, CryptoError> {
    let raw = Zeroizing::new(*key.expose_secret());
    let mut cipher_key = <Key as TryFrom<&[u8]>>::try_from(raw.as_slice())
        .map_err(|_| CryptoError::Authentication)?;
    let cipher = XChaCha20Poly1305::new(&cipher_key);
    cipher_key.as_mut_slice().zeroize();
    Ok(cipher)
}

fn owned_xnonce(nonce: &[u8; NONCE_LEN]) -> Result<XNonce, CryptoError> {
    <XNonce as TryFrom<&[u8]>>::try_from(nonce).map_err(|_| CryptoError::Authentication)
}

/// Associated data for the password-wrapped data key.
#[must_use]
pub fn master_wrap_aad(format_version: u32) -> Vec<u8> {
    build_aad(AAD_MASTER, format_version, None)
}

/// Associated data for the recovery-key wrap.
#[must_use]
pub fn recovery_wrap_aad(format_version: u32) -> Vec<u8> {
    build_aad(AAD_RECOVERY, format_version, None)
}

/// Associated data for one entry row.
#[must_use]
pub fn entry_aad(format_version: u32, id: &[u8; 16]) -> Vec<u8> {
    build_aad(AAD_ENTRY, format_version, Some(id))
}

/// Associated data for one attachment blob.
#[must_use]
pub fn blob_aad(format_version: u32, id: &[u8; 16]) -> Vec<u8> {
    build_aad(AAD_BLOB, format_version, Some(id))
}

fn build_aad(domain: &[u8], format_version: u32, id: Option<&[u8; 16]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 4 + id.map_or(0, |value| value.len()));
    out.extend_from_slice(domain);
    out.extend_from_slice(&format_version.to_le_bytes());
    if let Some(id) = id {
        out.extend_from_slice(id);
    }
    out
}

/// The last four characters of [`encode_recovery_key`], without the hyphen.
///
/// The recovery rotation shows the full key, then asks for this group before
/// it writes the vault.
#[must_use]
pub fn recovery_last_group(key: &SecretKey) -> SecretString {
    let encoded = encode_recovery_key(key);
    let group = encoded
        .expose_secret()
        .rsplit('-')
        .next()
        .unwrap_or_default();
    SecretString::from(group.to_string())
}

/// Whether `typed` is the last group of `key`.
///
/// ASCII spaces and hyphens are ignored. The comparison is constant time when
/// both sides are four characters.
#[must_use]
pub fn recovery_last_group_matches(key: &SecretKey, typed: &str) -> bool {
    let expected = recovery_last_group(key);
    let mut got = Zeroizing::new(String::new());
    for character in typed.chars() {
        if character.is_ascii_whitespace() || character == '-' {
            continue;
        }
        if !character.is_ascii() {
            return false;
        }
        got.push(character.to_ascii_uppercase());
    }
    if got.len() != expected.expose_secret().len() {
        return false;
    }
    bool::from(got.as_bytes().ct_eq(expected.expose_secret().as_bytes()))
}

/// Printable recovery key: Base32 of the key, then 8 Base32 characters of checksum.
///
/// The checksum is the first 5 bytes of SHA-256 over a fixed domain and the key.
/// Characters are grouped in fours. The caller shows this once.
#[must_use]
pub fn encode_recovery_key(key: &SecretKey) -> SecretString {
    let checksum = recovery_checksum(key.expose_secret());
    let mut body = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(key.expose_secret()));
    body.push_str(&data_encoding::BASE32_NOPAD.encode(&checksum));
    SecretString::from(group_recovery(&body))
}

/// Parse a recovery key, ignoring ASCII spaces, newlines, and hyphens.
///
/// The checksum is compared in constant time. A checksum miss and a malformed
/// string return the same error.
///
/// # Errors
///
/// Returns [`CryptoError::RecoveryKey`] when the text is not a valid key.
pub fn decode_recovery_key(text: &str) -> Result<SecretKey, CryptoError> {
    let mut raw = Zeroizing::new(String::new());
    for character in text.chars() {
        if character.is_ascii_whitespace() || character == '-' {
            continue;
        }
        if !character.is_ascii() {
            return Err(CryptoError::RecoveryKey);
        }
        raw.push(character.to_ascii_uppercase());
    }
    if raw.len() != RECOVERY_BODY_CHARS {
        return Err(CryptoError::RecoveryKey);
    }
    let (key_part, sum_part) = raw.split_at(RECOVERY_KEY_CHARS);
    let key_vec = data_encoding::BASE32_NOPAD
        .decode(key_part.as_bytes())
        .map_err(|_| CryptoError::RecoveryKey)?;
    let sum_vec = data_encoding::BASE32_NOPAD
        .decode(sum_part.as_bytes())
        .map_err(|_| CryptoError::RecoveryKey)?;
    let mut key_bytes = Zeroizing::new(key_vec);
    let mut sum_bytes = Zeroizing::new(sum_vec);
    if key_bytes.len() != KEY_LEN || sum_bytes.len() != RECOVERY_CHECKSUM_LEN {
        return Err(CryptoError::RecoveryKey);
    }
    let mut key = SecretBox::<[u8; KEY_LEN]>::default();
    key.expose_secret_mut().copy_from_slice(&key_bytes);
    let mut got = [0u8; RECOVERY_CHECKSUM_LEN];
    got.copy_from_slice(&sum_bytes);
    key_bytes.zeroize();
    sum_bytes.zeroize();
    let expected = recovery_checksum(key.expose_secret());
    if !bool::from(got.ct_eq(&expected)) {
        return Err(CryptoError::RecoveryKey);
    }
    Ok(key)
}

fn recovery_checksum(key: &[u8; KEY_LEN]) -> [u8; RECOVERY_CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_CHECKSUM_DOMAIN);
    hasher.update(key);
    let digest = hasher.finalize();
    let mut checksum = [0u8; RECOVERY_CHECKSUM_LEN];
    checksum.copy_from_slice(&digest[..RECOVERY_CHECKSUM_LEN]);
    checksum
}

fn group_recovery(body: &str) -> String {
    debug_assert_eq!(body.len(), RECOVERY_BODY_CHARS);
    let mut out = String::with_capacity(RECOVERY_BODY_CHARS + 14);
    for (index, character) in body.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push('-');
        }
        out.push(character);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{AssociatedData, ParamsBuilder};
    use zeroize::Zeroize;

    const RFC9106_TAG: [u8; 32] = [
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53,
        0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01,
        0xe6, 0x59,
    ];

    const RECOVERY_VECTOR: &str =
        "CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIR-CEIQ-D7DK-7PZ7";

    fn weak() -> KdfParams {
        KdfParams::for_tests()
    }

    fn derive_weak(
        password: &[u8],
        key_file: Option<&[u8]>,
        salt: &[u8; SALT_LEN],
        params: &KdfParams,
    ) -> SecretKey {
        derive_kek_inner(password, key_file, salt, params).expect("test kdf")
    }

    #[test]
    fn argon2id_matches_rfc9106_vector() {
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(&[0x04; 12]).expect("associated data"))
            .build()
            .expect("rfc parameters");
        let argon2 =
            Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params)
                .expect("rfc secret");
        let mut tag = [0u8; 32];
        argon2
            .hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag)
            .expect("rfc hash");
        assert_eq!(tag, RFC9106_TAG);

        let mut other = [0u8; 32];
        argon2
            .hash_password_into(&[0x02; 32], &[0x02; 16], &mut other)
            .expect("rfc hash");
        assert_ne!(other, RFC9106_TAG);
        tag.zeroize();
        other.zeroize();
    }

    #[test]
    fn derive_kek_is_deterministic_and_input_sensitive() {
        let params = weak();
        let salt = [0x42; SALT_LEN];
        let other_salt = [0x43; SALT_LEN];
        let first = derive_weak(b"correct horse", None, &salt, &params);
        let second = derive_weak(b"correct horse", None, &salt, &params);
        assert_eq!(first.expose_secret(), second.expose_secret());

        let other_password = derive_weak(b"correct horses", None, &salt, &params);
        let other_salt_key = derive_weak(b"correct horse", None, &other_salt, &params);
        assert_ne!(first.expose_secret(), other_password.expose_secret());
        assert_ne!(first.expose_secret(), other_salt_key.expose_secret());
    }

    #[test]
    fn key_file_is_the_argon2_secret() {
        let params = weak().with_key_file(true);
        let salt = [0x5A; SALT_LEN];
        let key_file = [0xAB; KEY_FILE_LEN];
        let derived = derive_weak(b"password", Some(&key_file), &salt, &params);
        let hashed = key_file_secret(&key_file);
        assert_eq!(hashed.len(), KEY_LEN);

        let built = Params::new(32, 1, 1, Some(KEY_LEN)).expect("params");
        let ctx = Argon2::new_with_secret(
            hashed.as_slice(),
            Algorithm::Argon2id,
            Version::V0x13,
            built.clone(),
        )
        .expect("hashed secret");
        let mut expected = [0u8; KEY_LEN];
        ctx.hash_password_into(b"password", &salt, &mut expected)
            .expect("hash");
        assert_eq!(derived.expose_secret(), &expected);

        let raw = Argon2::new_with_secret(&key_file, Algorithm::Argon2id, Version::V0x13, built)
            .expect("raw secret");
        let mut raw_out = [0u8; KEY_LEN];
        raw.hash_password_into(b"password", &salt, &mut raw_out)
            .expect("raw hash");
        assert_ne!(derived.expose_secret(), &raw_out);

        let without = derive_weak(b"password", None, &salt, &weak());
        assert_ne!(derived.expose_secret(), without.expose_secret());
        assert_ne!(
            key_file_secret(&[0x11; 16]).as_slice(),
            key_file_secret(&[0x11; 17]).as_slice()
        );
        expected.zeroize();
        raw_out.zeroize();
    }

    #[test]
    fn key_file_length_is_a_fixed_width_integer_and_the_size_is_capped() {
        let file = [0xABu8; 16];
        let mut hashed = Sha256::new();
        hashed.update(KEY_FILE_HASH_DOMAIN);
        let length = 16u64.to_le_bytes();
        assert_eq!(length.len(), 8);
        hashed.update(length);
        hashed.update(file);
        assert_eq!(
            key_file_secret(&file).as_slice(),
            hashed.finalize().as_slice()
        );

        let mut decimal = Sha256::new();
        decimal.update(KEY_FILE_HASH_DOMAIN);
        decimal.update(b"16");
        decimal.update(file);
        assert_ne!(
            key_file_secret(&file).as_slice(),
            decimal.finalize().as_slice()
        );

        let params = weak().with_key_file(true);
        let salt = [0x5Au8; SALT_LEN];
        let too_big = vec![0x22u8; KEY_FILE_MAX_LEN + 1];
        assert_eq!(
            derive_kek_inner(b"password", Some(&too_big), &salt, &params).err(),
            Some(CryptoError::KeyFileSize)
        );
        assert_eq!(KEY_FILE_MAX_LEN, 1024 * 1024);
    }

    #[test]
    fn key_file_presence_must_match_the_header_flag() {
        let salt = [0x11; SALT_LEN];
        let required = weak().with_key_file(true);
        let file = [0x22; KEY_FILE_LEN];
        assert_eq!(
            derive_kek_inner(b"password", None, &salt, &required).err(),
            Some(CryptoError::KeyFileRequired)
        );
        assert_eq!(
            derive_kek_inner(b"password", Some(&file), &salt, &weak()).err(),
            Some(CryptoError::KeyFileUnexpected)
        );
        assert_eq!(
            derive_kek_inner(b"password", Some(&[0x22; 15]), &salt, &required).err(),
            Some(CryptoError::KeyFileSize)
        );
        let too_big = vec![0x22; KEY_FILE_MAX_LEN + 1];
        assert_eq!(
            derive_kek_inner(b"password", Some(&too_big), &salt, &required).err(),
            Some(CryptoError::KeyFileSize)
        );
        assert!(derive_kek_inner(b"password", Some(&file), &salt, &required).is_ok());
    }

    #[test]
    fn empty_and_overlong_passwords_are_rejected() {
        let salt = [0x01; SALT_LEN];
        assert_eq!(
            derive_kek_inner(b"", None, &salt, &weak()).err(),
            Some(CryptoError::Password)
        );
        let long = vec![b'a'; PASSWORD_MAX_LEN + 1];
        assert_eq!(
            derive_kek_inner(&long, None, &salt, &weak()).err(),
            Some(CryptoError::Password)
        );
    }

    #[test]
    fn release_policy_rejects_test_params() {
        let cheap = weak();
        assert!(cheap.memory_kib() < KDF_MEMORY_KIB_MIN_RELEASE);
        assert!(cheap.iterations() < KDF_ITERATIONS_MIN_RELEASE);
        assert_eq!(
            cheap.validate_for_release().err(),
            Some(CryptoError::KdfParamsRejected)
        );
        assert!(KdfParams::production().validate_for_release().is_ok());
        assert!(KdfParams::production().validate().is_ok());

        let salt = [0x09; SALT_LEN];
        let opened = derive_kek(b"password", None, &salt, &cheap);
        if cfg!(debug_assertions) {
            assert!(cheap.validate().is_ok());
            assert!(opened.is_ok());
        } else {
            assert_eq!(cheap.validate().err(), Some(CryptoError::KdfParamsRejected));
            assert_eq!(opened.err(), Some(CryptoError::KdfParamsRejected));
        }

        let low_time = KdfParams::try_new(KDF_MEMORY_KIB_MIN_RELEASE, 2, 4, false);
        if cfg!(debug_assertions) {
            assert!(low_time.is_ok());
        } else {
            assert_eq!(low_time.err(), Some(CryptoError::KdfParamsRejected));
        }
    }

    #[test]
    fn parameter_bounds_reject_extremes() {
        assert_eq!(
            KdfParams::try_new(KDF_MEMORY_KIB_MAX + 1, 3, 4, false).err(),
            Some(CryptoError::KdfParamsRejected)
        );
        assert_eq!(
            KdfParams::try_new(KDF_MEMORY_KIB_MIN_RELEASE, KDF_ITERATIONS_MAX + 1, 4, false).err(),
            Some(CryptoError::KdfParamsRejected)
        );
        assert_eq!(
            KdfParams::try_new(KDF_MEMORY_KIB_MIN_RELEASE, 3, 0, false).err(),
            Some(CryptoError::KdfParamsRejected)
        );
        assert_eq!(
            KdfParams::try_new(
                KDF_MEMORY_KIB_MIN_RELEASE,
                3,
                KDF_PARALLELISM_MAX + 1,
                false
            )
            .err(),
            Some(CryptoError::KdfParamsRejected)
        );
        let mut below_lanes = weak();
        below_lanes.parallelism = 4;
        below_lanes.memory_kib = 16;
        assert_eq!(
            below_lanes.validate_for_development().err(),
            Some(CryptoError::KdfParamsRejected)
        );
        assert!(KdfParams::try_new(KDF_MEMORY_KIB_MIN_RELEASE, 3, 4, true).is_ok());
    }

    #[test]
    fn for_tests_is_below_the_release_floor() {
        let cheap = weak();
        assert_eq!(
            KdfParams::try_new(
                cheap.memory_kib(),
                cheap.iterations(),
                cheap.parallelism(),
                false
            )
            .is_ok(),
            cfg!(debug_assertions)
        );
    }

    #[test]
    fn wrap_unwrap_round_trip_and_wrong_password() {
        let params = weak();
        let salt = random_salt().expect("salt");
        let kek = derive_weak(b"right-password", None, &salt, &params);
        let wrong = derive_weak(b"wrong-password", None, &salt, &params);
        let data_key = random_key().expect("data key");
        let aad = master_wrap_aad(FORMAT_VERSION);
        let wrapped = wrap_key(&kek, &data_key, &aad).expect("wrap");
        assert_eq!(wrapped.ciphertext.len(), KEY_LEN + TAG_LEN);

        let opened = unwrap_key(&kek, &wrapped, &aad).expect("unwrap");
        assert_eq!(opened.expose_secret(), data_key.expose_secret());
        assert_eq!(
            unwrap_key(&wrong, &wrapped, &aad).err(),
            Some(CryptoError::Authentication)
        );
        assert_eq!(
            unwrap_key(&kek, &wrapped, &recovery_wrap_aad(FORMAT_VERSION)).err(),
            Some(CryptoError::Authentication)
        );
    }

    #[test]
    fn tampered_ciphertext_nonce_and_swapped_rows_fail() {
        let key = random_key().expect("key");
        let id_a = [0xA1; 16];
        let id_b = [0xB2; 16];
        let aad_a = entry_aad(FORMAT_VERSION, &id_a);
        let aad_b = entry_aad(FORMAT_VERSION, &id_b);
        let sealed_a = encrypt(&key, b"alpha", &aad_a).expect("seal a");
        let sealed_b = encrypt(&key, b"beta", &aad_b).expect("seal b");

        let mut flipped = sealed_a.clone();
        flipped.ciphertext[0] ^= 0x01;
        assert_eq!(
            decrypt(&key, &flipped, &aad_a).err(),
            Some(CryptoError::Authentication)
        );

        let mut bad_nonce = sealed_a.clone();
        bad_nonce.nonce[0] ^= 0x01;
        assert_eq!(
            decrypt(&key, &bad_nonce, &aad_a).err(),
            Some(CryptoError::Authentication)
        );

        let mut short = sealed_a.clone();
        short.ciphertext.pop();
        assert_eq!(
            decrypt(&key, &short, &aad_a).err(),
            Some(CryptoError::Authentication)
        );

        assert_eq!(
            decrypt(&key, &sealed_a, &aad_b).err(),
            Some(CryptoError::Authentication)
        );
        let swapped = Sealed {
            nonce: sealed_a.nonce,
            ciphertext: sealed_b.ciphertext.clone(),
        };
        assert_eq!(
            decrypt(&key, &swapped, &aad_a).err(),
            Some(CryptoError::Authentication)
        );
        assert_eq!(
            decrypt(&key, &sealed_a, &entry_aad(FORMAT_VERSION + 1, &id_a)).err(),
            Some(CryptoError::Authentication)
        );
        assert_eq!(
            decrypt(&key, &sealed_a, &blob_aad(FORMAT_VERSION, &id_a)).err(),
            Some(CryptoError::Authentication)
        );

        let opened = decrypt(&key, &sealed_a, &aad_a).expect("open");
        assert_eq!(opened.expose_secret(), b"alpha");
    }

    #[test]
    fn nonces_are_unique_and_ciphertexts_differ() {
        let key = random_key().expect("key");
        let mut nonces = std::collections::HashSet::new();
        let mut previous = None;
        for _ in 0..128 {
            let sealed = encrypt(&key, b"same plaintext", b"same aad").expect("seal");
            assert_eq!(sealed.nonce.len(), NONCE_LEN);
            assert_ne!(sealed.nonce, [0u8; NONCE_LEN]);
            assert!(nonces.insert(sealed.nonce));
            if let Some(other) = previous.replace(sealed.ciphertext.clone()) {
                assert_ne!(other, sealed.ciphertext);
            }
            assert_eq!(sealed.ciphertext.len(), b"same plaintext".len() + TAG_LEN);
        }
        let empty = encrypt(&key, b"", b"aad").expect("empty");
        let opened = decrypt(&key, &empty, b"aad").expect("open empty");
        assert!(opened.expose_secret().is_empty());
    }

    #[test]
    fn password_change_rewraps_without_changing_the_data_key() {
        let params = weak();
        let salt = [0x77; SALT_LEN];
        let old_kek = derive_weak(b"old-password", None, &salt, &params);
        let new_kek = derive_weak(b"new-password-value", None, &salt, &params);
        let data_key = random_key().expect("data key");
        let aad = master_wrap_aad(FORMAT_VERSION);
        let wrapped = wrap_key(&old_kek, &data_key, &aad).expect("wrap");
        let rewrapped = rewrap_key(&wrapped, &old_kek, &new_kek, &aad).expect("rewrap");

        assert_eq!(
            unwrap_key(&old_kek, &rewrapped, &aad).err(),
            Some(CryptoError::Authentication)
        );
        let opened = unwrap_key(&new_kek, &rewrapped, &aad).expect("new unwrap");
        assert_eq!(opened.expose_secret(), data_key.expose_secret());
        let still_old = unwrap_key(&old_kek, &wrapped, &aad).expect("old still opens");
        assert_eq!(still_old.expose_secret(), data_key.expose_secret());
    }

    #[test]
    fn recovery_key_checksum_vector_and_unlock() {
        let key = SecretBox::init_with_mut(|slot: &mut [u8; KEY_LEN]| *slot = [0x11; KEY_LEN]);
        let encoded = encode_recovery_key(&key);
        assert_eq!(encoded.expose_secret(), RECOVERY_VECTOR);

        let decoded = decode_recovery_key(RECOVERY_VECTOR).expect("decode");
        assert_eq!(decoded.expose_secret(), key.expose_secret());

        let messy = RECOVERY_VECTOR.to_ascii_lowercase().replace('-', " \n");
        let from_messy = decode_recovery_key(&messy).expect("messy decode");
        assert_eq!(from_messy.expose_secret(), key.expose_secret());

        let mut typo = RECOVERY_VECTOR.to_owned();
        typo.replace_range(0..1, "D");
        assert_eq!(
            decode_recovery_key(&typo).err(),
            Some(CryptoError::RecoveryKey)
        );
        let mut bad_sum = RECOVERY_VECTOR.to_owned();
        bad_sum.replace_range(bad_sum.len() - 1..bad_sum.len(), "6");
        assert_eq!(
            decode_recovery_key(&bad_sum).err(),
            Some(CryptoError::RecoveryKey)
        );
        assert_eq!(
            decode_recovery_key(&RECOVERY_VECTOR[..RECOVERY_VECTOR.len() - 5]).err(),
            Some(CryptoError::RecoveryKey)
        );
        assert_eq!(
            decode_recovery_key("not a key").err(),
            Some(CryptoError::RecoveryKey)
        );

        let recovery = generate_recovery_key().expect("recovery");
        let printed = encode_recovery_key(&recovery);
        let typed = decode_recovery_key(printed.expose_secret()).expect("typed");
        let data_key = random_key().expect("data key");
        let aad = recovery_wrap_aad(FORMAT_VERSION);
        let wrapped = wrap_key(&recovery, &data_key, &aad).expect("wrap");
        let opened = unwrap_key(&typed, &wrapped, &aad).expect("recovery unwrap");
        assert_eq!(opened.expose_secret(), data_key.expose_secret());
        let master = random_key().expect("master");
        assert_eq!(
            unwrap_key(&master, &wrapped, &aad).err(),
            Some(CryptoError::Authentication)
        );
    }

    #[test]
    fn generated_key_file_has_the_full_length() {
        let file = generate_key_file().expect("key file");
        assert_eq!(file.expose_secret().len(), KEY_FILE_LEN);
        assert_ne!(file.expose_secret(), &[0u8; KEY_FILE_LEN]);
    }
}
