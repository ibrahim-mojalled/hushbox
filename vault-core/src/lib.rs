//! Vault cryptography.
//!
//! Key derivation and authenticated encryption live in this crate. The
//! desktop shell calls into it; it never derives keys or encrypts on its own.
//! An unlocked data key stays inside a [`secrecy::SecretBox`] and is zeroized on drop.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod commands;
mod crypto;
mod generator;
mod import_logins;
pub mod model;
pub mod platform;
mod selftest;
pub mod session;
mod totp;
mod vault;

pub use crypto::{
    blob_aad, decode_recovery_key, decrypt, derive_kek, encode_recovery_key, encrypt, entry_aad,
    generate_key_file, generate_recovery_key, master_wrap_aad, random_key, random_salt,
    recovery_wrap_aad, rewrap_key, unwrap_key, wrap_key, CryptoError, KdfParams, Sealed, SecretKey,
    FORMAT_VERSION, KDF_ITERATIONS_MAX, KDF_ITERATIONS_MIN_RELEASE, KDF_MEMORY_KIB_MAX,
    KDF_MEMORY_KIB_MIN_RELEASE, KDF_PARALLELISM_MAX, KDF_PARALLELISM_MIN, KEY_FILE_HASH_DOMAIN,
    KEY_FILE_LEN, KEY_FILE_MAX_LEN, KEY_FILE_MIN_LEN, KEY_LEN, NONCE_LEN, PASSWORD_MAX_LEN,
    SALT_LEN, TAG_LEN,
};
pub use generator::{
    generate_passphrase, generate_password, GeneratedSecret, GeneratorError, PassphraseOptions,
    PasswordOptions, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
};
pub use selftest::{run_selftest, security_status, SecurityStatus, SelfTestMode, SelfTestReport};
pub use totp::{
    normalize_totp_secret, totp_code, totp_from_base32, totp_from_otpauth, TotpAlgorithm, TotpCode,
    TotpParams, TotpParseError,
};
pub use vault::{
    write_key_file, BackupStatus, Vault, VaultError, DAILY_SNAPSHOTS, DEFAULT_BACKUP_COUNT,
    MAX_ATTACHMENT_BYTES, MAX_BACKUP_COUNT, MAX_DAILY_SNAPSHOTS,
};
