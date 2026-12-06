//! The `--selftest` checks and the Settings security report.
//!
//! The passphrase, entry secret, attachment, and TOTP secret are fixed test
//! values. They are never written into the report. Full mode deletes its
//! directory afterwards. Write and read mode keep the directory the caller
//! named, and both refuse the app-data folders.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::commands::VAULT_EXTENSION;
use crate::crypto::{generate_key_file, KdfParams, FORMAT_VERSION};
use crate::model::{AttachmentRef, Entry, EntryKind, SecretField, TotpRecord};
use crate::platform::{
    self, clipboard_backend, core_dumps_disabled, probe_clipboard, probe_content_protection,
    probe_lock_signals, system_bus_state, CheckState, ClipboardProbe, MemoryClipboard,
};
use crate::session::{CommandError, Session};
use crate::totp::{totp_code, totp_from_base32, TotpAlgorithm};
use crate::vault::{sync_containing_dir, Vault, VaultError, DEFAULT_BACKUP_COUNT};

const PASS_A: &[u8] = b"hushbox-selftest-passphrase-v1";
const PASS_B: &[u8] = b"hushbox-selftest-passphrase-v2";
const ENTRY_SECRET: &str = "hushbox-selftest-entry-secret";
const ATTACHMENT: &[u8] = b"hushbox-selftest-attachment";
const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const ENTRY_NAME: &str = "selftest";
const TOTP_WHEN: u64 = 1_700_000_000;

/// Which self-test to run.
#[derive(Debug)]
pub enum SelfTestMode {
    /// Create a throwaway file in a fresh temp directory and delete it.
    Full,
    /// Create `dir/selftest.hushbox` for a later [`SelfTestMode::Read`].
    Write(PathBuf),
    /// Open the file written by [`SelfTestMode::Write`].
    Read(PathBuf),
}

/// Plain-text lines. None of them contain a passphrase, key, or entry secret.
#[derive(Debug)]
pub struct SelfTestReport {
    /// False when any check failed or the directory was refused.
    pub ok: bool,
    /// `name: state` lines, ending in `result: ok` or `result: failed`.
    pub lines: Vec<String>,
}

/// One row on the security status screen.
#[derive(Debug, Clone, Serialize)]
pub struct StatusLine {
    /// Short check name.
    pub name: String,
    /// What this machine is doing right now.
    pub state: String,
    /// The limit, in ordinary language.
    pub detail: String,
}

/// Version, commit, and the non-secret protection lines.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityStatus {
    /// Application version.
    pub version: String,
    /// Build commit, or `unknown`.
    pub commit: String,
    /// Protection rows. This does not include a passphrase or clipboard text.
    pub lines: Vec<StatusLine>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format_version: u32,
    entry_name: String,
    attachment_bytes: u64,
}

struct Checks {
    ok: bool,
    lines: Vec<String>,
}

impl Checks {
    fn new() -> Self {
        Self {
            ok: true,
            lines: Vec::new(),
        }
    }

    fn record(&mut self, name: &str, state: &str, success: bool) {
        if !success {
            self.ok = false;
        }
        self.lines.push(format!("{name}: {state}"));
    }
}

struct Workspace {
    dir: PathBuf,
    remove_on_drop: bool,
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Run the self-test. `probe_clipboard_now` writes and clears the clipboard.
///
/// # Errors
///
/// This function does not return `Err`. A failed check sets [`SelfTestReport::ok`]
/// to false and still returns every line it could collect.
pub fn run_selftest(
    mode: SelfTestMode,
    params: &KdfParams,
    probe_clipboard_now: bool,
) -> SelfTestReport {
    let mut checks = Checks::new();
    checks.record("version", env!("CARGO_PKG_VERSION"), true);
    checks.record("commit", env!("HUSHBOX_COMMIT"), true);
    let mode_name = match &mode {
        SelfTestMode::Full => "full",
        SelfTestMode::Write(_) => "write",
        SelfTestMode::Read(_) => "read",
    };
    checks.record("mode", mode_name, true);

    match prepare(&mode) {
        Ok(workspace) => {
            exercise(&mut checks, &workspace.dir, params, &mode);
            drop(workspace);
        }
        Err(()) => {
            checks.record("directory", "refused", false);
        }
    }
    protections(&mut checks, probe_clipboard_now);
    let result = if checks.ok { "ok" } else { "failed" };
    checks.lines.push(format!("result: {result}"));
    SelfTestReport {
        ok: checks.ok,
        lines: checks.lines,
    }
}

/// The status screen. It does not create a vault and does not touch the clipboard.
#[must_use]
pub fn security_status(version: &str) -> SecurityStatus {
    let mut rows = Vec::new();
    let dumps = core_dumps_disabled();
    rows.push(state_row(
        "core_dumps",
        dumps,
        "disabled",
        "not available",
        "Core dumps are disabled for this process.",
        "This OS has no call that disables core dumps. Windows can still write a dump when LocalDumps is enabled.",
        "The process can still write a core file.",
    ));
    let debugger = platform::debugger_attach_state();
    rows.push(state_row(
        "debugger_attach",
        debugger,
        debugger_state(debugger),
        "not available",
        debugger_detail(debugger),
        "This OS has no call that denies a debugger.",
        "The debugger-attach call was refused.",
    ));
    let capture = platform::content_protection_state();
    rows.push(state_row(
        "content_protection",
        capture,
        "requested",
        "not available",
        "Capture exclusion was requested for this window.",
        "A screenshot of an unlocked window is possible on this OS.",
        "The capture-exclusion call was refused.",
    ));
    rows.push(line(
        "clipboard_exclusion",
        "not checked",
        "This screen does not write to the clipboard. hushbox --selftest makes the exclusion call.",
        true,
    ));
    rows.push(line(
        "clipboard_backend",
        clipboard_backend(),
        clipboard_detail(),
        true,
    ));
    if let Ok(dir) = temporary_probe_dir() {
        file_lock_line(&mut rows, &dir);
        rename_line(&mut rows, &dir);
        let _ = fs::remove_dir_all(&dir);
    } else {
        rows.push(line(
            "file_lock",
            "failed",
            "The temporary directory could not be created.",
            false,
        ));
    }
    rows.extend(signal_lines(false));
    SecurityStatus {
        version: version.to_string(),
        commit: env!("HUSHBOX_COMMIT").to_string(),
        lines: rows.into_iter().filter_map(|item| item.row()).collect(),
    }
}

struct Row {
    name: &'static str,
    state: String,
    detail: String,
    ok: bool,
}

impl Row {
    fn row(self) -> Option<StatusLine> {
        Some(StatusLine {
            name: self.name.to_string(),
            state: self.state,
            detail: self.detail,
        })
    }
}

fn line(name: &'static str, state: &str, detail: &str, ok: bool) -> Row {
    Row {
        name,
        state: state.to_string(),
        detail: detail.to_string(),
        ok,
    }
}

fn prepare(mode: &SelfTestMode) -> Result<Workspace, ()> {
    let (dir, remove_on_drop) = match mode {
        SelfTestMode::Full => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir()
                .join(format!("hushbox-selftest-{}-{nanos}", std::process::id()));
            (dir, true)
        }
        SelfTestMode::Write(dir) | SelfTestMode::Read(dir) => (dir.clone(), false),
    };
    if path_is_forbidden(&dir, &forbidden_roots()) {
        return Err(());
    }
    if !matches!(mode, SelfTestMode::Read(_)) {
        fs::create_dir_all(&dir).map_err(|_| ())?;
    }
    let canonical = fs::canonicalize(&dir).unwrap_or(dir.clone());
    if path_is_forbidden(&canonical, &forbidden_roots()) {
        if remove_on_drop {
            let _ = fs::remove_dir_all(&dir);
        }
        return Err(());
    }
    Ok(Workspace {
        dir: canonical,
        remove_on_drop,
    })
}

fn exercise(checks: &mut Checks, dir: &Path, params: &KdfParams, mode: &SelfTestMode) {
    match mode {
        SelfTestMode::Read(_) => {
            if read_back(checks, dir).is_err() {
                checks.ok = false;
            }
        }
        SelfTestMode::Write(_) => {
            if write_new(checks, dir, params).is_err() {
                checks.ok = false;
            }
        }
        SelfTestMode::Full => {
            if full(checks, dir, params).is_err() {
                checks.ok = false;
            }
        }
    }
}

fn write_new(checks: &mut Checks, dir: &Path, params: &KdfParams) -> Result<(), ()> {
    let vault_path = dir.join(format!("selftest.{VAULT_EXTENSION}"));
    let key_path = dir.join("selftest.key");
    if vault_path.exists() {
        checks.record("vault_create", "already present", false);
        return Err(());
    }
    let key = key_bytes(&key_path).map_err(|_| {
        checks.record("key_file", "failed", false);
    })?;
    let mut session = Session::new(Box::new(MemoryClipboard::default()));
    let recovery = session
        .create_vault(
            &vault_path,
            PASS_A,
            Some(key.expose_secret()),
            &params.with_key_file(true),
        )
        .map_err(|_| {
            checks.record("vault_create", "failed", false);
        })?;
    drop(recovery);
    checks.record("vault_create", "created", true);
    fill_and_check(
        &mut session,
        dir,
        checks,
        &vault_path,
        PASS_A,
        key.expose_secret(),
    )?;
    write_manifest(dir).map_err(|_| {
        checks.record("manifest", "failed", false);
    })?;
    checks.record("manifest", "written", true);
    Ok(())
}

fn read_back(checks: &mut Checks, dir: &Path) -> Result<(), ()> {
    let manifest = read_manifest(dir).map_err(|_| {
        checks.record("manifest", "failed", false);
    })?;
    if manifest.format_version != FORMAT_VERSION || manifest.entry_name != ENTRY_NAME {
        checks.record("manifest", "mismatch", false);
        return Err(());
    }
    checks.record("manifest", "read", true);
    let vault_path = dir.join(format!("selftest.{VAULT_EXTENSION}"));
    let key = fs::read(dir.join("selftest.key")).map_err(|_| {
        checks.record("key_file", "failed", false);
    })?;
    let key = Zeroizing::new(key);
    let mut session = Session::new(Box::new(MemoryClipboard::default()));
    session
        .unlock(&vault_path, PASS_A, Some(key.as_slice()))
        .map_err(|_| {
            checks.record("unlock", "failed", false);
        })?;
    checks.record("unlock", "opened", true);
    confirm_locked_out(checks, &vault_path, PASS_A, key.as_slice())?;
    verify_contents(&mut session, dir, checks)?;
    session.lock_vault().map_err(|_| {
        checks.record("lock", "failed", false);
    })?;
    checks.record("lock", "locked", true);
    Ok(())
}

fn full(checks: &mut Checks, dir: &Path, params: &KdfParams) -> Result<(), ()> {
    let vault_path = dir.join(format!("selftest.{VAULT_EXTENSION}"));
    let key_path = dir.join("selftest.key");
    let key = key_bytes(&key_path).map_err(|_| {
        checks.record("key_file", "failed", false);
    })?;
    let key_slice = key.expose_secret();
    let mut session = Session::new(Box::new(MemoryClipboard::default()));
    let recovery = session
        .create_vault(
            &vault_path,
            PASS_A,
            Some(key_slice),
            &params.with_key_file(true),
        )
        .map_err(|_| {
            checks.record("vault_create", "failed", false);
        })?;
    let recovery = SecretString::from(recovery);
    checks.record("vault_create", "created", true);
    let entry_id = fill_entry(&mut session, dir).map_err(|_| {
        checks.record("entry", "failed", false);
    })?;
    checks.record("entry", "saved", true);
    confirm_locked_out(checks, &vault_path, PASS_A, key_slice)?;
    session.lock_vault().map_err(|_| ())?;
    if session.unlock(&vault_path, PASS_A, None).is_ok() {
        checks.record("key_file", "not required", false);
        return Err(());
    }
    session
        .unlock(&vault_path, PASS_A, Some(key_slice))
        .map_err(|_| {
            checks.record("unlock", "failed", false);
        })?;
    checks.record("key_file", "required", true);
    checks.record("unlock", "opened", true);
    verify_entry(&mut session, dir, &entry_id, checks)?;
    session.lock_vault().map_err(|_| ())?;
    session
        .unlock_with_recovery(&vault_path, recovery.expose_secret())
        .map_err(|_| {
            checks.record("recovery_unlock", "failed", false);
        })?;
    checks.record("recovery_unlock", "opened", true);
    verify_entry(&mut session, dir, &entry_id, checks)?;
    session.lock_vault().map_err(|_| ())?;
    session
        .unlock(&vault_path, PASS_A, Some(key_slice))
        .map_err(|_| {
            checks.record("unlock", "failed", false);
        })?;
    session
        .change_password(PASS_A, Some(key_slice), PASS_B)
        .map_err(|_| {
            checks.record("password_change", "failed", false);
        })?;
    checks.record("password_change", "changed", true);
    session.lock_vault().map_err(|_| ())?;
    if session.unlock(&vault_path, PASS_A, Some(key_slice)).is_ok() {
        checks.record("password_change", "old password still works", false);
        return Err(());
    }
    session
        .unlock_with_recovery(&vault_path, recovery.expose_secret())
        .map_err(|_| {
            checks.record("recovery_unlock", "failed after password change", false);
        })?;
    session.lock_vault().map_err(|_| ())?;
    session
        .unlock(&vault_path, PASS_B, Some(key_slice))
        .map_err(|_| {
            checks.record("unlock", "failed after password change", false);
        })?;
    let rotated = session
        .begin_rotate_recovery(PASS_B, Some(key_slice))
        .map_err(|_| {
            checks.record("data_key_rotation", "failed", false);
        })?;
    let rotated = SecretString::from(rotated);
    let last_group = rotated
        .expose_secret()
        .rsplit('-')
        .next()
        .unwrap_or_default()
        .to_string();
    session.commit_rotate_recovery(&last_group).map_err(|_| {
        checks.record("data_key_rotation", "failed", false);
    })?;
    checks.record("data_key_rotation", "rotated", true);
    session.lock_vault().map_err(|_| ())?;
    if session
        .unlock_with_recovery(&vault_path, recovery.expose_secret())
        .is_ok()
    {
        checks.record("data_key_rotation", "old recovery still works", false);
        return Err(());
    }
    session
        .unlock_with_recovery(&vault_path, rotated.expose_secret())
        .map_err(|_| {
            checks.record("data_key_rotation", "new recovery failed", false);
        })?;
    verify_entry(&mut session, dir, &entry_id, checks)?;
    session.lock_vault().map_err(|_| ())?;
    open_backup(checks, &vault_path, PASS_B, key_slice, 1)?;
    open_backup(checks, &vault_path, PASS_A, key_slice, 2)?;
    checks.record("backup_rotation", "rotated", true);
    Ok(())
}

fn fill_and_check(
    session: &mut Session,
    dir: &Path,
    checks: &mut Checks,
    vault_path: &Path,
    password: &[u8],
    key: &[u8],
) -> Result<(), ()> {
    let entry_id = fill_entry(session, dir).map_err(|_| {
        checks.record("entry", "failed", false);
    })?;
    checks.record("entry", "saved", true);
    confirm_locked_out(checks, vault_path, password, key)?;
    verify_entry(session, dir, &entry_id, checks)?;
    session.lock_vault().map_err(|_| {
        checks.record("lock", "failed", false);
    })?;
    checks.record("lock", "locked", true);
    Ok(())
}

fn fill_entry(session: &mut Session, dir: &Path) -> Result<String, CommandError> {
    let mut entry = Entry {
        id: String::new(),
        kind: EntryKind::Login,
        name: ENTRY_NAME.to_string(),
        username: "selftest".to_string(),
        password: ENTRY_SECRET.to_string(),
        websites: Vec::new(),
        app: String::new(),
        totp: Some(TotpRecord {
            secret: TOTP_SECRET.to_string(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: "selftest".to_string(),
        }),
        recovery_codes: Vec::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
        attachments: Vec::new(),
        tags: Vec::new(),
        favorite: false,
        created_at: 0,
        updated_at: 0,
    };
    let id = session.save_entry(entry.clone())?;
    entry.id = id.clone();
    let attachment = dir.join("attachment.bin");
    fs::write(&attachment, ATTACHMENT).map_err(|_| CommandError::Unavailable)?;
    let stored: AttachmentRef = session.import_attachment(&id, &attachment)?;
    let _ = fs::remove_file(&attachment);
    if stored.size != ATTACHMENT.len() as u64 {
        return Err(CommandError::Rejected);
    }
    let _ = entry;
    Ok(id)
}

fn verify_entry(
    session: &mut Session,
    dir: &Path,
    id: &str,
    checks: &mut Checks,
) -> Result<(), ()> {
    let password = session
        .reveal_field(id, &SecretField::Password)
        .map_err(|_| ())?;
    let password_ok = password == ENTRY_SECRET;
    drop(password);
    if !password_ok {
        checks.record("entry", "mismatch", false);
        return Err(());
    }
    let view = session.read_entry(id).map_err(|_| ())?;
    let attachment = view.attachments.first().ok_or(())?;
    let exported = dir.join("attachment-check.bin");
    session
        .export_attachment(&attachment.blob_id, &exported)
        .map_err(|_| ())?;
    let bytes = fs::read(&exported).map_err(|_| ())?;
    let _ = fs::remove_file(&exported);
    if bytes != ATTACHMENT {
        checks.record("attachment", "mismatch", false);
        return Err(());
    }
    checks.record("attachment", "verified", true);
    let expected = totp_from_base32(TOTP_SECRET, TotpAlgorithm::Sha1, 6, 30)
        .ok()
        .and_then(|params| totp_code(&params, TOTP_WHEN).ok());
    let actual = session.entry_totp(id, TOTP_WHEN).ok();
    let totp_ok = match (expected, actual) {
        (Some(expected), Some(actual)) => expected.code == actual.code,
        _ => false,
    };
    if !totp_ok {
        checks.record("totp", "mismatch", false);
        return Err(());
    }
    checks.record("totp", "verified", true);
    Ok(())
}

fn verify_contents(session: &mut Session, dir: &Path, checks: &mut Checks) -> Result<(), ()> {
    let entries = session.list_entries().map_err(|_| ())?;
    let entry = entries
        .iter()
        .find(|entry| entry.name == ENTRY_NAME)
        .ok_or(())?;
    verify_entry(session, dir, &entry.id, checks)
}

fn confirm_locked_out(
    checks: &mut Checks,
    path: &Path,
    password: &[u8],
    key: &[u8],
) -> Result<(), ()> {
    if path.as_os_str().is_empty() {
        checks.record("file_lock", "failed", false);
        return Err(());
    }
    match Vault::open(path, password, Some(key), DEFAULT_BACKUP_COUNT) {
        Err(VaultError::Locked) => {
            checks.record("file_lock", "held", true);
            Ok(())
        }
        Ok(vault) => {
            drop(vault);
            checks.record("file_lock", "not held", false);
            Err(())
        }
        Err(_) => {
            checks.record("file_lock", "failed", false);
            Err(())
        }
    }
}

fn open_backup(
    checks: &mut Checks,
    vault_path: &Path,
    password: &[u8],
    key: &[u8],
    index: u32,
) -> Result<(), ()> {
    let path = sibling(vault_path, &format!(".bak.{index}"));
    match Vault::open(&path, password, Some(key), 0) {
        Ok(vault) => {
            drop(vault);
            Ok(())
        }
        Err(_) => {
            checks.record("backup_rotation", "failed", false);
            Err(())
        }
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

fn key_bytes(path: &Path) -> Result<secrecy::SecretBox<[u8; crate::KEY_LEN]>, ()> {
    let key = generate_key_file().map_err(|_| ())?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| ())?;
    file.write_all(key.expose_secret()).map_err(|_| ())?;
    file.sync_all().map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

fn write_manifest(dir: &Path) -> Result<(), ()> {
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        entry_name: ENTRY_NAME.to_string(),
        attachment_bytes: ATTACHMENT.len() as u64,
    };
    let text = serde_json::to_vec(&manifest).map_err(|_| ())?;
    fs::write(dir.join("selftest-manifest.json"), text).map_err(|_| ())
}

fn read_manifest(dir: &Path) -> Result<Manifest, ()> {
    let bytes = fs::read(dir.join("selftest-manifest.json")).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn protections(checks: &mut Checks, probe_clipboard_now: bool) {
    if let Ok(dir) = temporary_probe_dir() {
        let mut rows = Vec::new();
        rename_line(&mut rows, &dir);
        for row in rows {
            checks.record(row.name, &row.state, row.ok);
        }
        let _ = fs::remove_dir_all(&dir);
    } else {
        checks.record("atomic_rename", "failed", false);
        checks.record("directory_flush", "failed", false);
    }
    for row in protection_rows(probe_clipboard_now) {
        checks.record(row.name, &row.state, row.ok);
    }
}

fn protection_rows(probe_clipboard_now: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    let _ = platform::disable_core_dumps_and_ptrace();
    let dumps = core_dumps_disabled();
    rows.push(state_row(
        "core_dumps",
        dumps,
        "disabled",
        "not available",
        "Core dumps are disabled for this process.",
        "This OS has no call that disables core dumps. Windows can still write a dump when LocalDumps is enabled.",
        "The process can still write a core file.",
    ));
    let debugger = platform::debugger_attach_state();
    rows.push(state_row(
        "debugger_attach",
        debugger,
        debugger_state(debugger),
        "not available",
        debugger_detail(debugger),
        "This OS has no call that denies a debugger.",
        "The debugger-attach call was refused.",
    ));
    let capture = probe_content_protection();
    rows.push(state_row(
        "content_protection",
        capture,
        "requested",
        "not available",
        "Capture exclusion was requested and the platform kept the flag.",
        "A screenshot of an unlocked window is possible on this OS.",
        "The capture-exclusion call was refused.",
    ));
    if probe_clipboard_now {
        rows.push(clipboard_row(probe_clipboard()));
    } else {
        rows.push(line(
            "clipboard_exclusion",
            "not checked",
            "This screen does not write to the clipboard. hushbox --selftest makes the exclusion call.",
            true,
        ));
    }
    rows.push(line(
        "clipboard_backend",
        clipboard_backend(),
        clipboard_detail(),
        true,
    ));
    rows.extend(signal_lines(true));
    rows
}

fn signal_lines(probe: bool) -> Vec<Row> {
    if probe {
        let _ = probe_lock_signals();
    }
    let mut rows = Vec::new();
    let screen = platform::screen_lock_state();
    rows.push(state_row(
        "screen_lock",
        screen,
        "subscribed",
        "clock-jump fallback",
        screen_detail(screen),
        "Screen lock does not lock the vault on this OS. A clock jump of more than 15 seconds still locks it.",
        "The screen-lock subscription was refused. A clock jump of more than 15 seconds still locks the vault.",
    ));
    let sleep = platform::sleep_state();
    rows.push(state_row(
        "sleep",
        sleep,
        "subscribed",
        "clock-jump fallback",
        sleep_detail(sleep),
        "Sleep does not lock the vault on this OS. A clock jump of more than 15 seconds still locks it.",
        "The sleep subscription was refused. A clock jump of more than 15 seconds still locks the vault.",
    ));
    let bus = system_bus_state();
    let (bus_state, bus_ok, bus_detail) = match bus {
        CheckState::Active => (
            "present",
            true,
            "The system bus is up, so logind sleep and lock signals can be delivered.",
        ),
        CheckState::Unavailable if cfg!(target_os = "linux") => (
            "absent",
            true,
            "No system bus is reachable. Sleep and screen lock use the clock jump. The vault file still opens.",
        ),
        CheckState::Unavailable => (
            "not applicable",
            true,
            "This OS does not use a D-Bus system bus for lock signals.",
        ),
        _ => ("failed", false, "The system bus check failed."),
    };
    rows.push(line("system_bus", bus_state, bus_detail, bus_ok));
    rows.push(line(
        "clock_jump",
        "active",
        "A wall-clock jump of more than 15 seconds locks the vault.",
        true,
    ));
    rows
}

fn state_row(
    name: &'static str,
    state: CheckState,
    active: &str,
    fallback_or_unavailable: &str,
    active_detail: &str,
    unavailable_detail: &str,
    failed_detail: &str,
) -> Row {
    match state {
        CheckState::Active => line(name, active, active_detail, true),
        CheckState::Unavailable | CheckState::Fallback => {
            line(name, fallback_or_unavailable, unavailable_detail, true)
        }
        CheckState::Pending => line(name, "pending", "This check has not finished.", true),
        CheckState::Failed => line(name, "failed", failed_detail, false),
    }
}

fn debugger_state(state: CheckState) -> &'static str {
    match state {
        CheckState::Active if cfg!(target_os = "macos") => "denied",
        CheckState::Active => "other-user denied",
        _ => "not available",
    }
}

fn debugger_detail(state: CheckState) -> &'static str {
    if cfg!(target_os = "macos") && state == CheckState::Active {
        "ptrace(PT_DENY_ATTACH) was accepted and the core limit is 0. Root can still attach, and a debugger that attached first is not detached."
    } else if cfg!(target_os = "linux") && state == CheckState::Active {
        "The process is not dumpable, so another user cannot ptrace it. Root still can."
    } else {
        "This OS has no call that denies a debugger."
    }
}

fn screen_detail(state: CheckState) -> &'static str {
    if state != CheckState::Active {
        return "Screen lock does not lock the vault on this OS. A clock jump of more than 15 seconds still locks it.";
    }
    if cfg!(target_os = "linux") {
        "logind Lock locks the vault. The clock jump is still checked."
    } else if cfg!(windows) {
        "Windows session lock locks the vault. The clock jump is still checked."
    } else if cfg!(target_os = "macos") {
        "The screen-lock notification locks the vault. The clock jump is still checked."
    } else {
        "A screen-lock signal locks the vault. The clock jump is still checked."
    }
}

fn sleep_detail(state: CheckState) -> &'static str {
    if state != CheckState::Active {
        return "Sleep does not lock the vault on this OS. A clock jump of more than 15 seconds still locks it.";
    }
    if cfg!(target_os = "linux") {
        "logind PrepareForSleep locks the vault when sleep starts. The clock jump is still checked."
    } else if cfg!(windows) {
        "Windows suspend notification locks the vault. The clock jump is still checked."
    } else if cfg!(target_os = "macos") {
        "NSWorkspaceWillSleepNotification locks the vault. The clock jump is still checked."
    } else {
        "A sleep signal locks the vault. The clock jump is still checked."
    }
}

fn clipboard_row(probe: ClipboardProbe) -> Row {
    let ok = probe.exclusion_called && probe.roundtrip && probe.cleared;
    let state = if ok {
        "call succeeded"
    } else if probe.exclusion_called && !probe.cleared {
        "clear left the text"
    } else if probe.exclusion_called {
        "roundtrip failed"
    } else {
        "failed"
    };
    line(
        "clipboard_exclusion",
        state,
        &format!("Backend {}. {}", probe.backend, clipboard_detail()),
        ok,
    )
}

fn clipboard_detail() -> &'static str {
    match clipboard_backend() {
        "wayland" => "Wayland uses the data-control protocol and the KDE history hint. A compositor without that protocol cannot take the call. Clearing asks the compositor to drop the selection.",
        "x11" => "X11 sets x-kde-passwordManagerHint and clears the CLIPBOARD selection. A manager that ignores the hint can keep a copy. PRIMARY selection is not used.",
        "wayland-or-x11" => "Both Wayland and X11 are set. The clipboard call prefers Wayland and falls back to X11 if Wayland refuses.",
        "windows" => "Windows sets ExcludeClipboardContentFromMonitorProcessing. A manager that ignores it can keep a copy.",
        "macos" => "macOS sets the unofficial org.nspasteboard.ConcealedType type. A manager that ignores it can keep a copy.",
        _ => "No clipboard session is available.",
    }
}

fn file_lock_line(rows: &mut Vec<Row>, dir: &Path) {
    let ok = temp_file_lock(dir);
    let detail = "A second open of a temporary file was blocked. This is not the open vault file.";
    rows.push(line(
        "file_lock",
        if ok { "held" } else { "failed" },
        detail,
        ok,
    ));
}

fn temp_file_lock(dir: &Path) -> bool {
    let path = dir.join("lock-probe");
    let Ok(first) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
    else {
        return false;
    };
    if first.try_lock().is_err() {
        return false;
    }
    let Ok(second) = OpenOptions::new().read(true).write(true).open(&path) else {
        return false;
    };
    matches!(second.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

fn rename_line(rows: &mut Vec<Row>, dir: &Path) {
    let destination = dir.join("rename-probe");
    let temporary = dir.join("rename-probe.tmp");
    let renamed = (|| -> Result<(), ()> {
        fs::write(&temporary, b"probe").map_err(|_| ())?;
        // A read-only handle cannot be flushed on Windows.
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temporary)
            .and_then(|file| file.sync_all())
            .map_err(|_| ())?;
        fs::rename(&temporary, &destination).map_err(|_| ())?;
        let read_back = fs::read(&destination).map_err(|_| ())?;
        if read_back != b"probe" {
            return Err(());
        }
        Ok(())
    })();
    rows.push(line(
        "atomic_rename",
        if renamed.is_ok() {
            "replaced"
        } else {
            "failed"
        },
        "A temporary file was renamed over the destination and the new bytes were read back.",
        renamed.is_ok(),
    ));
    let flushed = sync_containing_dir(&destination).is_ok();
    let (state, detail) = if !flushed {
        ("failed", "The file or its directory could not be flushed.")
    } else if cfg!(unix) {
        (
            "flushed",
            "The file was flushed and the parent directory was opened and flushed.",
        )
    } else {
        (
            "file flushed, directory sync not available",
            "Windows cannot open a directory and flush it through the file API. The file itself is flushed, and a crash can still lose the directory entry until Windows writes its metadata.",
        )
    };
    rows.push(line("directory_flush", state, detail, flushed));
}

fn temporary_probe_dir() -> Result<PathBuf, ()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("hushbox-status-{nanos}"));
    if path_is_forbidden(&dir, &forbidden_roots()) {
        return Err(());
    }
    fs::create_dir_all(&dir).map_err(|_| ())?;
    Ok(dir)
}

fn forbidden_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(home) = home_dir() {
        #[cfg(target_os = "linux")]
        {
            roots.push(xdg_dir("XDG_DATA_HOME", &home, ".local/share").join(crate_id()));
            roots.push(xdg_dir("XDG_CONFIG_HOME", &home, ".config").join(crate_id()));
            roots.push(xdg_dir("XDG_STATE_HOME", &home, ".local/state").join(crate_id()));
        }
        #[cfg(target_os = "macos")]
        {
            roots.push(home.join("Library/Application Support").join(crate_id()));
            roots.push(home.join("Library/Caches").join(crate_id()));
        }
    }
    #[cfg(windows)]
    {
        if let Some(dir) = std::env::var_os("APPDATA") {
            roots.push(PathBuf::from(dir).join(crate_id()));
        }
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            roots.push(PathBuf::from(dir).join(crate_id()));
        }
    }
    roots
}

fn crate_id() -> &'static str {
    "com.hushbox.vault"
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

#[cfg(target_os = "linux")]
fn xdg_dir(var: &str, home: &Path, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(fallback))
}

pub(crate) fn path_is_forbidden(path: &Path, roots: &[PathBuf]) -> bool {
    let path = normalize(path);
    roots.iter().any(|root| {
        let root = normalize(root);
        path == root || path.starts_with(&root)
    })
}

fn normalize(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_round_trip_hides_secrets_and_refuses_app_data() {
        let params = KdfParams::for_tests();
        let report = run_selftest(SelfTestMode::Full, &params, false);
        let text = report.lines.join("\n");
        assert!(report.ok, "{text}");
        assert!(text.contains("result: ok"));
        if std::env::var_os("HUSHBOX_EXPECT_NO_BUS").is_some() {
            assert!(text.contains("system_bus: absent"), "{text}");
            assert!(text.contains("screen_lock: clock-jump fallback"), "{text}");
            assert!(text.contains("sleep: clock-jump fallback"), "{text}");
        }
        assert!(text.contains("recovery_unlock: opened"));
        assert!(text.contains("data_key_rotation: rotated"));
        assert!(text.contains("backup_rotation: rotated"));
        assert!(!text.contains("hushbox-selftest-passphrase"));
        assert!(!text.contains("hushbox-selftest-entry-secret"));
        assert!(!text.contains("hushbox-selftest-attachment"));
        assert!(!text.contains("JBSWY3DPEHPK3PXP"));
        assert!(!text.contains("hushbox-clipboard-probe"));

        let root = std::env::temp_dir().join(format!("hushbox-forbid-{}", std::process::id()));
        let app_data = root.join("com.hushbox.vault");
        let inside = app_data.join("nested");
        assert!(path_is_forbidden(&inside, std::slice::from_ref(&app_data)));
        assert!(path_is_forbidden(
            &app_data,
            std::slice::from_ref(&app_data)
        ));
        assert!(!path_is_forbidden(&root, std::slice::from_ref(&app_data)));

        let dir = std::env::temp_dir().join(format!("hushbox-upgrade-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let write = run_selftest(SelfTestMode::Write(dir.clone()), &params, false);
        assert!(write.ok, "{}", write.lines.join("\n"));
        let read = run_selftest(SelfTestMode::Read(dir.clone()), &params, false);
        assert!(read.ok, "{}", read.lines.join("\n"));
        assert!(dir.join(format!("selftest.{VAULT_EXTENSION}")).is_file());
        let _ = fs::remove_dir_all(&dir);

        let status = security_status("0.1.0");
        let rendered = format!("{status:?}");
        assert_eq!(status.version, "0.1.0");
        assert!(!rendered.contains("hushbox-selftest"));
        assert!(status.lines.iter().any(|row| row.name == "clock_jump"));
    }

    #[test]
    fn clipboard_probe_when_requested() {
        if std::env::var_os("HUSHBOX_CLIPBOARD_PROBE").is_none() {
            return;
        }
        let probe = crate::platform::probe_clipboard();
        let rendered = format!("{probe:?}");
        assert!(
            probe.exclusion_called && probe.roundtrip && probe.cleared,
            "{rendered}"
        );
        assert!(!rendered.contains("hushbox-clipboard-probe"));
        assert!(
            probe.backend == "x11"
                || probe.backend == "wayland"
                || probe.backend == "windows"
                || probe.backend == "macos"
        );
    }
}
