//! Platform limits for clipboard history, core dumps, and session lock.
//!
//! The only `unsafe` in this crate is the Linux `prctl` call below.
#![allow(unsafe_code)]

use std::time::Duration;

/// Where a secret copy can be kept out of clipboard history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryExclusion {
    /// The platform accepted a history-exclusion flag.
    ///
    /// Linux sets `x-kde-passwordManagerHint`. Windows sets
    /// `ExcludeClipboardContentFromMonitorProcessing`, which covers clipboard
    /// history and cloud clipboard upload.
    Applied,
    /// This platform's clipboard API has no history-exclusion flag. Vault still
    /// clears the clipboard on lock and exit when it still holds our value.
    Unsupported,
}

/// Whether [`SecretClipboard::set_secret`] can exclude clipboard history.
pub fn history_exclusion() -> HistoryExclusion {
    if cfg!(any(target_os = "linux", target_os = "windows")) {
        HistoryExclusion::Applied
    } else {
        HistoryExclusion::Unsupported
    }
}

/// Whether the window can block screen capture.
///
/// Tauri's content protection is applied on Windows. It is not available on
/// Linux, so a screenshot of an unlocked window is possible there.
pub fn content_protection_supported() -> bool {
    cfg!(windows)
}

/// The operating system refused a clipboard or process-limit request.
///
/// The error carries no secret and no system detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformError;

impl std::fmt::Display for PlatformError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the operating system refused the request")
    }
}

/// A clipboard that can hold one secret and later show what it currently contains.
pub trait SecretClipboard: Send {
    /// Store a secret and request history exclusion where the platform allows it.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating system clipboard refuses the write.
    fn set_secret(&mut self, text: &str) -> Result<(), PlatformError>;

    /// Read the current text, if the clipboard holds text.
    ///
    /// # Errors
    ///
    /// Returns an error when the clipboard cannot be read.
    fn read(&mut self) -> Result<Option<String>, PlatformError>;

    /// Remove the current clipboard text.
    ///
    /// # Errors
    ///
    /// Returns an error when the clipboard cannot be cleared.
    fn clear(&mut self) -> Result<(), PlatformError>;
}

/// In-memory clipboard used by tests and by the library when no display is open.
#[derive(Default)]
pub struct MemoryClipboard {
    text: Option<String>,
    /// Set when a secret was stored through [`SecretClipboard::set_secret`].
    pub excluded_from_history: bool,
}

impl std::fmt::Debug for MemoryClipboard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryClipboard")
            .field("text", &self.text.as_ref().map(|_| "<redacted>"))
            .field("excluded_from_history", &self.excluded_from_history)
            .finish()
    }
}

impl SecretClipboard for MemoryClipboard {
    fn set_secret(&mut self, text: &str) -> Result<(), PlatformError> {
        self.text = Some(text.to_string());
        self.excluded_from_history = true;
        Ok(())
    }

    fn read(&mut self) -> Result<Option<String>, PlatformError> {
        Ok(self.text.clone())
    }

    fn clear(&mut self) -> Result<(), PlatformError> {
        self.text = None;
        Ok(())
    }
}

/// The operating-system clipboard.
pub struct SystemClipboard {
    inner: arboard::Clipboard,
}

impl SystemClipboard {
    /// Open the system clipboard.
    ///
    /// # Errors
    ///
    /// Returns an error when the desktop session has no clipboard.
    pub fn open() -> Result<Self, PlatformError> {
        arboard::Clipboard::new()
            .map(|inner| Self { inner })
            .map_err(|_| PlatformError)
    }
}

impl SecretClipboard for SystemClipboard {
    fn set_secret(&mut self, text: &str) -> Result<(), PlatformError> {
        #[cfg(target_os = "linux")]
        {
            use arboard::SetExtLinux;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.to_string())
                .map_err(|_| PlatformError)
        }
        #[cfg(windows)]
        {
            use arboard::SetExtWindows;
            // One flag covers history and cloud upload. Combining it with the
            // narrower flags is what arboard tells callers not to do.
            self.inner
                .set()
                .exclude_from_monitoring()
                .text(text.to_string())
                .map_err(|_| PlatformError)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            self.inner
                .set_text(text.to_string())
                .map_err(|_| PlatformError)
        }
    }

    fn read(&mut self) -> Result<Option<String>, PlatformError> {
        match self.inner.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(_) => Err(PlatformError),
        }
    }

    fn clear(&mut self) -> Result<(), PlatformError> {
        self.inner.clear().map_err(|_| PlatformError)
    }
}

/// Disable core dumps and ptrace on Linux.
///
/// `PR_SET_DUMPABLE` to 0 makes the kernel refuse core dumps and refuse
/// `ptrace` from another user. Root can still attach. Other platforms have no
/// equivalent call here; Windows content protection is separate.
///
/// # Errors
///
/// Returns an error when `prctl` fails.
pub fn disable_core_dumps_and_ptrace() -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes a single integer flag. No pointers are passed.
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if result != 0 {
            return Err(PlatformError);
        }
    }
    Ok(())
}

/// Whether a logind signal should lock the vault.
pub fn os_event_should_lock(interface_member: &str, starting_sleep: Option<bool>) -> bool {
    match interface_member {
        "Lock" => true,
        "PrepareForSleep" => starting_sleep.unwrap_or(false),
        _ => false,
    }
}

/// Listen for logind sleep and session-lock signals.
///
/// The thread exits if the system bus is not available. The inactivity timer
/// and the wall-clock jump check still run. Windows has no logind bus; session
/// lock there is not delivered into this process, and suspend is caught by the
/// wall-clock jump instead.
pub fn spawn_os_lock_watcher(on_lock: impl Fn() + Send + Sync + 'static) {
    #[cfg(target_os = "linux")]
    {
        let on_lock = std::sync::Arc::new(on_lock);
        let _ = std::thread::Builder::new()
            .name("vault-session-lock".to_string())
            .spawn(move || {
                let Ok(connection) = dbus::blocking::Connection::new_system() else {
                    return;
                };
                watch_logind(&connection, &on_lock);
            });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = on_lock;
    }
}

#[cfg(target_os = "linux")]
fn watch_logind(
    connection: &dbus::blocking::Connection,
    on_lock: &std::sync::Arc<impl Fn() + Send + Sync + 'static>,
) {
    use dbus::message::MatchRule;
    let lock_callback = std::sync::Arc::clone(on_lock);
    let _ = connection.add_match(
        MatchRule::new_signal("org.freedesktop.login1.Session", "Lock"),
        move |_: (), _: &dbus::blocking::Connection, _: &dbus::Message| {
            if os_event_should_lock("Lock", None) {
                lock_callback();
            }
            true
        },
    );
    let sleep_callback = std::sync::Arc::clone(on_lock);
    let _ = connection.add_match(
        MatchRule::new_signal("org.freedesktop.login1.Manager", "PrepareForSleep"),
        move |(starting,): (bool,), _: &dbus::blocking::Connection, _: &dbus::Message| {
            if os_event_should_lock("PrepareForSleep", Some(starting)) {
                sleep_callback();
            }
            true
        },
    );
    loop {
        let _ = connection.process(Duration::from_secs(1));
    }
}

/// Allow only the app's own origin. Remote http(s) navigation is refused.
pub fn navigation_allowed(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    match scheme {
        "tauri" | "asset" | "about" => true,
        "http" | "https" => {
            let host = rest.trim_start_matches('/');
            host == "tauri.localhost" || host.starts_with("tauri.localhost/")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{MemoryClipboard, SecretClipboard};

    #[test]
    fn debug_hides_clipboard_text() {
        let mut clipboard = MemoryClipboard::default();
        clipboard.set_secret("clipboard-secret-value").expect("set");
        let printed = format!("{clipboard:?}");
        assert!(!printed.contains("clipboard-secret-value"));
        assert!(printed.contains("<redacted>"));
        assert!(clipboard.excluded_from_history);
    }
}
