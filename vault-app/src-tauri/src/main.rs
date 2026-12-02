//! The Tauri shell. The webview cannot see the filesystem, a shell, or the network.
//!
//! Devtools are off because the `tauri` dependency does not enable the `devtools`
//! feature. Paths are chosen with the dialog plugin inside Rust.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

use vault::commands::{self, Locations, VAULT_EXTENSION};
use vault::crypto::KdfParams;
use vault::model::{AttachmentRef, Entry, EntrySummary, EntryView, SecretField};
use vault::platform::{self, SystemClipboard};
use vault::session::{CommandError, Generated, Session};
use vault::totp::TotpCode;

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
    fn pick_import(&mut self) -> Result<PathBuf, CommandError> {
        pick_open(&self.app)
    }
    fn pick_export(&mut self) -> Result<PathBuf, CommandError> {
        pick_save(&self.app)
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
        .add_filter("Vault", &[VAULT_EXTENSION])
        .blocking_pick_file()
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

fn save_vault_file(app: &tauri::AppHandle) -> Result<PathBuf, CommandError> {
    app.dialog()
        .file()
        .add_filter("Vault", &[VAULT_EXTENSION])
        .set_file_name(format!("Vault.{VAULT_EXTENSION}"))
        .blocking_save_file()
        .ok_or(CommandError::Rejected)?
        .into_path()
        .map_err(|_| CommandError::Unavailable)
}

fn session(state: &AppState) -> Result<std::sync::MutexGuard<'_, Session>, CommandError> {
    state.session.lock().map_err(|_| CommandError::Locked)
}

/// Open an existing vault.
#[tauri::command]
fn unlock(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    password: String,
    key_file: bool,
    recovery: Option<String>,
) -> Result<(), CommandError> {
    let mut dialogs = AppDialogs { app };
    commands::unlock(
        &mut session(&state)?,
        &mut dialogs,
        password.as_bytes(),
        key_file,
        recovery.as_deref(),
    )
}

/// Create a vault and return its recovery key once.
#[tauri::command]
fn create_vault(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    password: String,
    use_key_file: bool,
) -> Result<String, CommandError> {
    let mut dialogs = AppDialogs { app };
    commands::create_vault(
        &mut session(&state)?,
        &mut dialogs,
        password.as_bytes(),
        use_key_file,
        &KdfParams::production(),
    )
}

/// Lock the open vault and tell the page to drop everything it is showing.
#[tauri::command]
fn lock_vault(state: tauri::State<AppState>, app: tauri::AppHandle) -> Result<(), CommandError> {
    let result = commands::lock_vault(&mut session(&state)?);
    if result.is_ok() {
        let _ = app.emit("vault-locked", ());
    }
    result
}

/// List entries without secrets.
#[tauri::command]
fn list_entries(state: tauri::State<AppState>) -> Result<Vec<EntrySummary>, CommandError> {
    commands::list_entries(&mut session(&state)?)
}

/// Search entries. Notes can match, but they are not returned.
#[tauri::command]
fn search_entries(
    state: tauri::State<AppState>,
    query: String,
) -> Result<Vec<EntrySummary>, CommandError> {
    commands::search_entries(&mut session(&state)?, &query)
}

/// Open one entry with secrets removed.
#[tauri::command]
fn read_entry(state: tauri::State<AppState>, id: String) -> Result<EntryView, CommandError> {
    commands::read_entry(&mut session(&state)?, &id)
}

/// Return one field of one entry.
#[tauri::command]
fn reveal_field(
    state: tauri::State<AppState>,
    id: String,
    field: SecretField,
) -> Result<String, CommandError> {
    commands::reveal_field(&mut session(&state)?, &id, &field)
}

/// Copy one field. The value stays in Rust.
#[tauri::command]
fn copy_field(
    state: tauri::State<AppState>,
    id: String,
    field: SecretField,
) -> Result<(), CommandError> {
    commands::copy_field(&mut session(&state)?, &id, &field)
}

/// Copy text the page already holds. The page does not touch the clipboard.
#[tauri::command]
fn copy_text(state: tauri::State<AppState>, text: String) -> Result<(), CommandError> {
    commands::copy_text(&mut session(&state)?, &text)
}

/// Save an entry.
#[tauri::command]
fn save_entry(state: tauri::State<AppState>, entry: Entry) -> Result<String, CommandError> {
    commands::save_entry(&mut session(&state)?, entry)
}

/// Delete an entry.
#[tauri::command]
fn delete_entry(state: tauri::State<AppState>, id: String) -> Result<(), CommandError> {
    commands::delete_entry(&mut session(&state)?, &id)
}

/// Attach a file chosen in a dialog.
#[tauri::command]
fn import_attachment(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    entry_id: String,
) -> Result<AttachmentRef, CommandError> {
    let mut dialogs = AppDialogs { app };
    commands::import_attachment(&mut session(&state)?, &mut dialogs, &entry_id)
}

/// Write an attachment to a path chosen in a dialog.
#[tauri::command]
fn export_attachment(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    blob_id: String,
) -> Result<(), CommandError> {
    let mut dialogs = AppDialogs { app };
    commands::export_attachment(&mut session(&state)?, &mut dialogs, &blob_id)
}

/// Remove an attachment.
#[tauri::command]
fn remove_attachment(
    state: tauri::State<AppState>,
    entry_id: String,
    blob_id: String,
) -> Result<(), CommandError> {
    commands::remove_attachment(&mut session(&state)?, &entry_id, &blob_id)
}

/// Generate a password.
#[tauri::command]
fn generate_password(
    state: tauri::State<AppState>,
    options: PasswordOptions,
) -> Result<Generated, CommandError> {
    commands::generate_password(&mut session(&state)?, &options)
}

/// Generate a passphrase and its entropy.
#[tauri::command]
fn generate_passphrase(
    state: tauri::State<AppState>,
    options: vault::generator::PassphraseOptions,
) -> Result<Generated, CommandError> {
    commands::generate_passphrase(&mut session(&state)?, &options)
}

/// Current TOTP code. The secret is not returned.
#[tauri::command]
fn entry_totp(
    state: tauri::State<AppState>,
    id: String,
    unix_time: u64,
) -> Result<TotpCode, CommandError> {
    commands::entry_totp(&mut session(&state)?, &id, unix_time)
}

/// Change the master password without rotating the data key.
#[tauri::command]
fn change_password(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
    new_password: String,
) -> Result<(), CommandError> {
    session(&state)?.ensure_unlocked()?;
    let mut dialogs = AppDialogs { app };
    let key = commands::load_key_file(&mut dialogs, key_file)?;
    commands::change_password(
        &mut session(&state)?,
        current.as_bytes(),
        key.as_deref(),
        new_password.as_bytes(),
    )
}

/// Change the password, rotate the data key, and return the new recovery key.
#[tauri::command]
fn rotate_password(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
    new_password: String,
) -> Result<String, CommandError> {
    session(&state)?.ensure_unlocked()?;
    let mut dialogs = AppDialogs { app };
    let key = commands::load_key_file(&mut dialogs, key_file)?;
    commands::rotate_password(
        &mut session(&state)?,
        current.as_bytes(),
        key.as_deref(),
        new_password.as_bytes(),
    )
}

/// Replace the recovery key.
#[tauri::command]
fn regenerate_recovery(state: tauri::State<AppState>) -> Result<String, CommandError> {
    commands::regenerate_recovery(&mut session(&state)?)
}

/// Rotate the data key and replace the recovery key.
#[tauri::command]
fn rotate_recovery(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    current: String,
    key_file: bool,
) -> Result<String, CommandError> {
    session(&state)?.ensure_unlocked()?;
    let mut dialogs = AppDialogs { app };
    let key = commands::load_key_file(&mut dialogs, key_file)?;
    commands::rotate_recovery(&mut session(&state)?, current.as_bytes(), key.as_deref())
}

/// Delete snapshots from before the last rotation.
#[tauri::command]
fn delete_old_backups(state: tauri::State<AppState>) -> Result<usize, CommandError> {
    commands::delete_old_backups(&mut session(&state)?)
}

/// Export under a new data key to a dialog-chosen path.
#[tauri::command]
fn export_vault(
    state: tauri::State<AppState>,
    app: tauri::AppHandle,
    password: String,
) -> Result<String, CommandError> {
    let mut dialogs = AppDialogs { app };
    commands::export_vault(
        &mut session(&state)?,
        &mut dialogs,
        password.as_bytes(),
        &KdfParams::production(),
    )
}

/// Reset the inactivity timer.
#[tauri::command]
fn note_activity(state: tauri::State<AppState>) -> Result<(), CommandError> {
    commands::note_activity(&mut session(&state)?)
}

/// Change auto-lock settings.
#[tauri::command]
fn set_lock_policy(
    state: tauri::State<AppState>,
    timeout_secs: u64,
    lock_on_minimize: bool,
) -> Result<commands::LockSettings, CommandError> {
    commands::set_lock_policy(
        &mut session(&state)?,
        Duration::from_secs(timeout_secs),
        lock_on_minimize,
    )
}

/// Build the window, refuse remote navigation, and start the lock monitors.
fn main() {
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
            .title("Vault")
            .inner_size(1100.0, 720.0)
            .on_navigation(|url| platform::navigation_allowed(url.as_str()))
            .build()?;
            if platform::content_protection_supported() {
                let _ = window.set_content_protected(true);
            }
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
                        let minimized = handle
                            .get_webview_window("main")
                            .and_then(|window| window.is_minimized().ok())
                            .unwrap_or(false);
                        if minimized {
                            session.note_minimized();
                        }
                        was_open && !session.is_unlocked()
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
            import_attachment,
            export_attachment,
            remove_attachment,
            generate_password,
            generate_passphrase,
            entry_totp,
            change_password,
            rotate_password,
            regenerate_recovery,
            rotate_recovery,
            delete_old_backups,
            export_vault,
            note_activity,
            set_lock_policy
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
