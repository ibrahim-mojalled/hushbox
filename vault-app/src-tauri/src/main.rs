//! The Tauri shell. The webview cannot see the filesystem, a shell, or the network.
//!
//! Devtools are off because the `tauri` dependency does not enable the `devtools`
//! feature. Paths are chosen with the dialog plugin inside Rust.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

use vault::commands::{
    self, ImportMapping, ImportPreview, ImportResult, Locations, VAULT_EXTENSION,
};
use vault::model::{AttachmentRef, Entry, EntrySummary, EntryView, SecretField};
use vault::platform::{self, SystemClipboard};
use vault::session::{CommandError, Generated, Session};
use vault::{
    run_selftest, KdfParams, PassphraseOptions, PasswordOptions, SecurityStatus, SelfTestMode,
    TotpCode,
};

struct AppState {
    session: Mutex<Session>,
}

struct AppDialogs {
    app: tauri::AppHandle,
}

impl Locations for AppDialogs {
    fn pick_vault(&mut self) -> Result<PathBuf, CommandError> {
        pick_vault_open(&self.app)
    }
    fn pick_key_file(&mut self) -> Result<PathBuf, CommandError> {
        pick_open(&self.app)
    }
    fn pick_key_file_save(&mut self) -> Result<PathBuf, CommandError> {
        save_key_file(&self.app)
    }
    fn pick_import(&mut self) -> Result<PathBuf, CommandError> {
        pick_open(&self.app)
    }
    fn pick_export(&mut self) -> Result<PathBuf, CommandError> {
        pick_save(&self.app)
    }
    fn pick_folder(&mut self) -> Result<PathBuf, CommandError> {
        pick_folder(&self.app)
    }
    fn pick_vault_save(&mut self) -> Result<PathBuf, CommandError> {
        save_vault_file(&self.app)
    }
}

fn pick_open(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .blocking_pick_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn pick_vault_open(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .add_filter("Hushbox", &[VAULT_EXTENSION])
        .add_filter("All files", &["*"])
        .blocking_pick_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn pick_folder(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .set_title("Backup folder")
        .blocking_pick_folder()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn pick_save(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .blocking_save_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn save_key_file(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .set_title("Save key file")
        .add_filter("Key file", &["key"])
        .add_filter("All files", &["*"])
        .set_file_name("Hushbox.key")
        .blocking_save_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn save_vault_file(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .add_filter("Hushbox", &[VAULT_EXTENSION])
        .add_filter("All files", &["*"])
        .set_file_name(format!("Hushbox.{VAULT_EXTENSION}"))
        .blocking_save_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn session(state: &AppState) -> Result<std::sync::MutexGuard<'_, Session>, CommandError> {
    state.session.lock().map_err(|_| CommandError::Locked)
}

fn with_session<T>(
    app: &tauri::AppHandle,
    body: impl FnOnce(&mut Session) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let state = app.state::<AppState>();
    let mut guard = session(&state)?;
    let result = body(&mut guard);
    drop(guard);
    result
}

/// Run work that opens a dialog or runs Argon2 away from the window thread.
///
/// A synchronous command runs on that thread. A blocking file dialog then waits
/// for the same thread to paint it, and the window stops responding.
async fn run_off_ui<T, F>(work: F) -> Result<T, CommandError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CommandError> + Send + 'static,
{
    match tauri::async_runtime::spawn_blocking(work).await {
        Ok(result) => result,
        Err(_) => Err(CommandError::Unavailable),
    }
}

/// Open an existing vault.
#[tauri::command]
async fn unlock(
    app: tauri::AppHandle,
    password: String,
    key_file: bool,
    recovery: Option<String>,
) -> Result<(), CommandError> {
    run_off_ui(move || {
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_vault()?;
        if let Some(recovery) = recovery.as_deref() {
            return with_session(&app, |session| {
                session.unlock_with_recovery(&path, recovery)
            });
        }
        let key = commands::load_key_file(&mut dialogs, key_file)?;
        with_session(&app, |session| {
            session.unlock(&path, password.as_bytes(), key.as_deref())
        })
    })
    .await
}

/// Create a vault and return its recovery key once.
#[tauri::command]
async fn create_vault(
    app: tauri::AppHandle,
    password: String,
    use_key_file: bool,
) -> Result<String, CommandError> {
    run_off_ui(move || {
        let mut dialogs = AppDialogs { app: app.clone() };
        let (path, key) = commands::choose_new_vault(&mut dialogs, use_key_file)?;
        let params = KdfParams::production().with_key_file(use_key_file);
        with_session(&app, |session| {
            session.create_vault(&path, password.as_bytes(), key.as_deref(), &params)
        })
    })
    .await
}

/// Lock the open vault and tell the page to drop everything it is showing.
#[tauri::command]
fn lock_vault(state: tauri::State<AppState>, app: tauri::AppHandle) -> Result<(), CommandError> {
    let result = commands::lock_vault(&mut *session(&state)?);
    if result.is_ok() {
        let _ = app.emit("vault-locked", ());
    }
    result
}

/// List entries without secrets.
#[tauri::command]
fn list_entries(state: tauri::State<AppState>) -> Result<Vec<EntrySummary>, CommandError> {
    commands::list_entries(&mut *session(&state)?)
}

/// Search entries. Notes can match, but they are not returned.
#[tauri::command]
fn search_entries(
    state: tauri::State<AppState>,
    query: String,
) -> Result<Vec<EntrySummary>, CommandError> {
    commands::search_entries(&mut *session(&state)?, &query)
}

/// Open one entry with secrets removed.
#[tauri::command]
fn read_entry(state: tauri::State<AppState>, id: String) -> Result<EntryView, CommandError> {
    commands::read_entry(&mut *session(&state)?, &id)
}

/// Return one field of one entry.
#[tauri::command]
fn reveal_field(
    state: tauri::State<AppState>,
    id: String,
    field: SecretField,
) -> Result<String, CommandError> {
    commands::reveal_field(&mut *session(&state)?, &id, &field)
}

/// Copy one field. The value stays in Rust.
#[tauri::command]
fn copy_field(
    state: tauri::State<AppState>,
    id: String,
    field: SecretField,
) -> Result<(), CommandError> {
    commands::copy_field(&mut *session(&state)?, &id, &field)
}

/// Copy text the page already holds. The page does not touch the clipboard.
#[tauri::command]
fn copy_text(state: tauri::State<AppState>, text: String) -> Result<(), CommandError> {
    commands::copy_text(&mut *session(&state)?, &text)
}

/// Save an entry.
#[tauri::command]
fn save_entry(state: tauri::State<AppState>, entry: Entry) -> Result<String, CommandError> {
    commands::save_entry(&mut *session(&state)?, entry)
}

/// Delete an entry.
#[tauri::command]
fn delete_entry(state: tauri::State<AppState>, id: String) -> Result<(), CommandError> {
    commands::delete_entry(&mut *session(&state)?, &id)
}

/// Choose a password CSV. The page receives counts, not the path or the rows.
#[tauri::command]
async fn begin_import_logins(app: tauri::AppHandle) -> Result<ImportPreview, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_import()?;
        with_session(&app, |session| session.stage_import(&path))
    })
    .await
}

/// Apply a column assignment chosen on the page. Counts only come back.
#[tauri::command]
fn map_import_logins(
    state: tauri::State<AppState>,
    mapping: ImportMapping,
) -> Result<ImportPreview, CommandError> {
    commands::map_import_logins(&mut *session(&state)?, mapping)
}

/// Save the password CSV chosen by [`begin_import_logins`].
#[tauri::command]
fn commit_import_logins(state: tauri::State<AppState>) -> Result<ImportResult, CommandError> {
    commands::commit_import_logins(&mut *session(&state)?)
}

/// Forget the password CSV chosen by [`begin_import_logins`].
#[tauri::command]
fn cancel_import_logins(state: tauri::State<AppState>) -> Result<(), CommandError> {
    commands::cancel_import_logins(&mut *session(&state)?)
}

/// Attach a file chosen in a dialog.
#[tauri::command]
async fn import_attachment(
    app: tauri::AppHandle,
    entry_id: String,
) -> Result<AttachmentRef, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_import()?;
        with_session(&app, |session| session.import_attachment(&entry_id, &path))
    })
    .await
}

/// Write an attachment to a path chosen in a dialog.
#[tauri::command]
async fn export_attachment(app: tauri::AppHandle, blob_id: String) -> Result<(), CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_export()?;
        with_session(&app, |session| session.export_attachment(&blob_id, &path))
    })
    .await
}

/// Remove an attachment.
#[tauri::command]
fn remove_attachment(
    state: tauri::State<AppState>,
    entry_id: String,
    blob_id: String,
) -> Result<(), CommandError> {
    commands::remove_attachment(&mut *session(&state)?, &entry_id, &blob_id)
}

/// Generate a password.
#[tauri::command]
fn generate_password(
    state: tauri::State<AppState>,
    options: PasswordOptions,
) -> Result<Generated, CommandError> {
    commands::generate_password(&mut *session(&state)?, &options)
}

/// Generate a passphrase and its entropy.
#[tauri::command]
fn generate_passphrase(
    state: tauri::State<AppState>,
    options: PassphraseOptions,
) -> Result<Generated, CommandError> {
    commands::generate_passphrase(&mut *session(&state)?, &options)
}

/// Current TOTP code. The secret is not returned.
#[tauri::command]
fn entry_totp(
    state: tauri::State<AppState>,
    id: String,
    unix_time: u64,
) -> Result<TotpCode, CommandError> {
    commands::entry_totp(&mut *session(&state)?, &id, unix_time)
}

/// Change the master password without rotating the data key.
#[tauri::command]
async fn change_password(
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
    new_password: String,
) -> Result<(), CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let key = commands::load_key_file(&mut dialogs, key_file)?;
        with_session(&app, |session| {
            commands::change_password(
                session,
                current.as_bytes(),
                key.as_deref(),
                new_password.as_bytes(),
            )
        })
    })
    .await
}

/// Generate a recovery key for a password change and data-key rotation.
///
/// The vault file is not written.
#[tauri::command]
async fn begin_rotate_password(
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
    new_password: String,
) -> Result<String, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let key = commands::load_key_file(&mut dialogs, key_file)?;
        with_session(&app, |session| {
            commands::begin_rotate_password(
                session,
                current.as_bytes(),
                key.as_deref(),
                new_password.as_bytes(),
            )
        })
    })
    .await
}

/// Change the password and rotate after the last group matches.
#[tauri::command]
async fn commit_rotate_password(
    app: tauri::AppHandle,
    confirmation: String,
) -> Result<(), CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| {
            commands::commit_rotate_password(session, &confirmation)
        })
    })
    .await
}

/// Generate a replacement recovery key. The vault file is not written.
#[tauri::command]
async fn begin_regenerate_recovery(app: tauri::AppHandle) -> Result<String, CommandError> {
    run_off_ui(move || with_session(&app, commands::begin_regenerate_recovery)).await
}

/// Write the new recovery wrap after the last group matches.
#[tauri::command]
async fn commit_regenerate_recovery(
    app: tauri::AppHandle,
    confirmation: String,
) -> Result<(), CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| {
            commands::commit_regenerate_recovery(session, &confirmation)
        })
    })
    .await
}

/// Generate a recovery key for rotation. The vault file is not written.
#[tauri::command]
async fn begin_rotate_recovery(
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
) -> Result<String, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let key = commands::load_key_file(&mut dialogs, key_file)?;
        with_session(&app, |session| {
            commands::begin_rotate_recovery(session, current.as_bytes(), key.as_deref())
        })
    })
    .await
}

/// Snapshot and rotate after the last group of the new recovery key matches.
#[tauri::command]
async fn commit_rotate_recovery(
    app: tauri::AppHandle,
    confirmation: String,
) -> Result<(), CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| {
            commands::commit_rotate_recovery(session, &confirmation)
        })
    })
    .await
}

/// Delete snapshots from before the last rotation.
#[tauri::command]
fn delete_old_backups(state: tauri::State<AppState>) -> Result<usize, CommandError> {
    commands::delete_old_backups(&mut *session(&state)?)
}

/// Export under a new data key to a dialog-chosen path.
#[tauri::command]
async fn export_vault(app: tauri::AppHandle, password: String) -> Result<String, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_vault_save()?;
        with_session(&app, |session| {
            session.export_vault(&path, password.as_bytes(), &KdfParams::production())
        })
    })
    .await
}

/// Reset the inactivity timer.
#[tauri::command]
fn note_activity(state: tauri::State<AppState>) -> Result<(), CommandError> {
    commands::note_activity(&mut *session(&state)?)
}

/// Backup settings for the open vault.
#[tauri::command]
fn backup_status(state: tauri::State<AppState>) -> Result<vault::BackupStatus, CommandError> {
    commands::backup_status(&mut *session(&state)?)
}

/// Change whether copies are written and how many are kept.
#[tauri::command]
fn set_backup_policy(
    state: tauri::State<AppState>,
    enabled: bool,
    rolling_count: u32,
    daily_count: u32,
) -> Result<vault::BackupStatus, CommandError> {
    commands::set_backup_policy(&mut *session(&state)?, enabled, rolling_count, daily_count)
}

/// Ask for a backup folder and store it.
#[tauri::command]
async fn choose_backup_directory(
    app: tauri::AppHandle,
) -> Result<vault::BackupStatus, CommandError> {
    run_off_ui(move || {
        with_session(&app, |session| session.ensure_unlocked())?;
        let mut dialogs = AppDialogs { app: app.clone() };
        let path = dialogs.pick_folder()?;
        with_session(&app, |session| session.set_backup_directory(&path))
    })
    .await
}

/// Put later copies beside the vault file.
#[tauri::command]
fn clear_backup_directory(
    state: tauri::State<AppState>,
) -> Result<vault::BackupStatus, CommandError> {
    commands::clear_backup_directory(&mut *session(&state)?)
}

/// Hide the backups-off notice until backups are turned on again.
#[tauri::command]
fn dismiss_backup_notice(
    state: tauri::State<AppState>,
) -> Result<vault::BackupStatus, CommandError> {
    commands::dismiss_backup_notice(&mut *session(&state)?)
}

/// Change auto-lock settings.
#[tauri::command]
fn set_lock_policy(
    state: tauri::State<AppState>,
    timeout_secs: u64,
    lock_on_minimize: bool,
) -> Result<commands::LockSettings, CommandError> {
    commands::set_lock_policy(
        &mut *session(&state)?,
        Duration::from_secs(timeout_secs),
        lock_on_minimize,
    )
}

/// Version, commit, and the protections active in this process.
#[tauri::command]
fn security_status(app: tauri::AppHandle) -> SecurityStatus {
    vault::security_status(&app.package_info().version.to_string())
}

const LICENSE_TEXT: &str = include_str!("../../../LICENSE.txt");
const THIRD_PARTY_NOTICES: &str = include_str!("../../../THIRD_PARTY_LICENSES.txt");

fn eula_revision() -> &'static str {
    LICENSE_TEXT
        .lines()
        .find_map(|line| line.strip_prefix("Revision: "))
        .expect("LICENSE.txt has Revision")
}

fn eula_marker(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| CommandError::Unavailable)?;
    fs::create_dir_all(&dir).map_err(|_| CommandError::Unavailable)?;
    Ok(dir.join("eula-accepted"))
}

/// Whether this install already agreed to the current license revision.
#[tauri::command]
fn eula_accepted(app: tauri::AppHandle) -> bool {
    eula_marker(&app)
        .ok()
        .and_then(|path| fs::read_to_string(path).ok())
        .is_some_and(|text| text.trim() == eula_revision())
}

/// Record agreement to the current license revision. The marker is not a vault.
#[tauri::command]
fn accept_eula(app: tauri::AppHandle) -> Result<(), CommandError> {
    let path = eula_marker(&app)?;
    fs::write(&path, eula_revision()).map_err(|_| CommandError::Unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// The proprietary license. This is not a secret.
#[tauri::command]
fn license_text() -> &'static str {
    LICENSE_TEXT
}

/// Notices for the open-source components bundled with Hushbox.
#[tauri::command]
fn third_party_notices() -> &'static str {
    THIRD_PARTY_NOTICES
}

/// `--selftest` runs before the window exists and then exits.
fn selftest_mode(args: &[String]) -> Option<Result<SelfTestMode, &'static str>> {
    let index = args.iter().position(|arg| arg == "--selftest")?;
    if index != 0 {
        return Some(Err("hushbox --selftest [write|read <dir>]"));
    }
    Some(match args {
        [flag] if flag == "--selftest" => Ok(SelfTestMode::Full),
        [flag, action, dir] if flag == "--selftest" && action == "write" => {
            Ok(SelfTestMode::Write(std::path::PathBuf::from(dir)))
        }
        [flag, action, dir] if flag == "--selftest" && action == "read" => {
            Ok(SelfTestMode::Read(std::path::PathBuf::from(dir)))
        }
        _ => Err("hushbox --selftest [write|read <dir>]"),
    })
}

/// Build the window, refuse remote navigation, and start the lock monitors.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(mode) = selftest_mode(&args) {
        let report = match mode {
            Ok(mode) => run_selftest(mode, &KdfParams::production(), true),
            Err(usage) => vault::SelfTestReport {
                ok: false,
                lines: vec!["result: failed".to_string(), format!("usage: {usage}")],
            },
        };
        platform::write_selftest_report(&report.lines);
        std::process::exit(if report.ok { 0 } else { 1 });
    }
    let clipboard = SystemClipboard::open()
        .map(|clipboard| Box::new(clipboard) as Box<dyn vault::platform::SecretClipboard>)
        .unwrap_or_else(|_| Box::new(vault::platform::MemoryClipboard::default()));
    let _ = platform::disable_core_dumps_and_ptrace();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            session: Mutex::new(Session::new(clipboard)),
        })
        .setup(|app| {
            let window = tauri::WebviewWindowBuilder::new(
                app,
                "main",
                tauri::WebviewUrl::App("index.html".into()),
            )
            .title("Hushbox")
            .inner_size(1100.0, 720.0)
            .on_navigation(|url| platform::navigation_allowed(url.as_str()))
            .build()?;
            let protected = if platform::content_protection_supported() {
                window.set_content_protected(true).is_ok()
            } else {
                false
            };
            platform::record_content_protection(protected);
            let handle = app.handle().clone();
            platform::spawn_os_lock_watcher(move || {
                let Some(state) = handle.try_state::<AppState>() else {
                    return;
                };
                let Ok(mut session) = state.session.lock() else {
                    return;
                };
                let was_open = session.is_unlocked();
                session.note_os_lock();
                drop(session);
                if was_open {
                    let _ = handle.emit("vault-locked", ());
                }
            });
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("vault-auto-lock".to_string())
                .spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(1));
                    let Some(state) = handle.try_state::<AppState>() else {
                        break;
                    };
                    let locked = {
                        let Ok(mut session) = state.session.lock() else {
                            continue;
                        };
                        let was_open = session.is_unlocked();
                        let _ = session
                            .poll_at(std::time::Instant::now(), std::time::SystemTime::now());
                        let watch_minimize =
                            session.policy().lock_on_minimize && session.is_unlocked();
                        let mut locked = was_open && !session.is_unlocked();
                        drop(session);
                        // Asking the window takes the UI thread. The session
                        // lock has to be free, or a click on that thread waits
                        // forever.
                        if watch_minimize {
                            let minimized = handle
                                .get_webview_window("main")
                                .and_then(|window| window.is_minimized().ok())
                                .unwrap_or(false);
                            if minimized {
                                if let Ok(mut session) = state.session.lock() {
                                    let still_open = session.is_unlocked();
                                    session.note_minimized();
                                    locked = locked || (still_open && !session.is_unlocked());
                                }
                            }
                        }
                        locked
                    };
                    if locked {
                        let _ = handle.emit("vault-locked", ());
                    }
                })
                .map_err(|error| anyhow_missing(error))?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            unlock,
            create_vault,
            lock_vault,
            list_entries,
            search_entries,
            read_entry,
            reveal_field,
            copy_field,
            copy_text,
            save_entry,
            delete_entry,
            begin_import_logins,
            map_import_logins,
            commit_import_logins,
            cancel_import_logins,
            import_attachment,
            export_attachment,
            remove_attachment,
            generate_password,
            generate_passphrase,
            entry_totp,
            change_password,
            begin_rotate_password,
            commit_rotate_password,
            begin_regenerate_recovery,
            commit_regenerate_recovery,
            begin_rotate_recovery,
            commit_rotate_recovery,
            delete_old_backups,
            export_vault,
            note_activity,
            set_lock_policy,
            backup_status,
            set_backup_policy,
            choose_backup_directory,
            clear_backup_directory,
            dismiss_backup_notice,
            security_status,
            eula_accepted,
            accept_eula,
            license_text,
            third_party_notices
        ])
        .build(tauri::generate_context!())
        .expect("the vault window failed to start")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(state) = app.try_state::<AppState>() {
                    if let Ok(mut session) = state.session.lock() {
                        let _ = session.lock_vault();
                    }
                }
            }
        });
}

fn anyhow_missing(error: std::io::Error) -> Box<dyn std::error::Error> {
    Box::new(error)
}
