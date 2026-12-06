//! Platform limits for clipboard history, core dumps, and session lock.
//!
//! `unsafe` in this file is the Linux `prctl` call and, on macOS, `setrlimit`
//! plus `ptrace(PT_DENY_ATTACH)`. Windows and macOS lock subscriptions live in
//! the sibling modules and are also `unsafe`. No other module in this crate
//! uses `unsafe`.
#![allow(unsafe_code)]

use std::sync::atomic::{AtomicU8, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "macos")]
#[path = "platform_macos.rs"]
mod macos;
#[cfg(windows)]
#[path = "platform_windows.rs"]
mod windows;

/// Where a secret copy can be kept out of clipboard history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryExclusion {
    /// The platform accepted a history-exclusion flag.
    ///
    /// Linux sets `x-kde-passwordManagerHint`. Windows sets
    /// `ExcludeClipboardContentFromMonitorProcessing`, which covers clipboard
    /// history and cloud clipboard upload. macOS sets the unofficial
    /// `org.nspasteboard.ConcealedType` pasteboard type.
    Applied,
    /// This platform's clipboard API has no history-exclusion flag. Hushbox still
    /// clears the clipboard on lock and exit when it still holds our value.
    Unsupported,
}

/// Whether [`SecretClipboard::set_secret`] can exclude clipboard history.
pub fn history_exclusion() -> HistoryExclusion {
    if cfg!(any(
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )) {
        HistoryExclusion::Applied
    } else {
        HistoryExclusion::Unsupported
    }
}

/// Whether the window can block screen capture.
///
/// Windows uses `WDA_EXCLUDEFROMCAPTURE`. macOS sets
/// `NSWindowSharingType::None`. Linux has no equivalent, so a screenshot of an
/// unlocked window is possible there.
pub fn content_protection_supported() -> bool {
    cfg!(any(windows, target_os = "macos"))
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

/// Result of one protection check. The text the user sees is chosen by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    /// The call was made and the platform accepted it.
    Active,
    /// This operating system has no equivalent call.
    Unavailable,
    /// The direct signal is absent. The clock-jump check is still active.
    Fallback,
    /// The platform has the call and refused it.
    Failed,
    /// The subscription thread has not reported yet.
    Pending,
}

const STATE_PENDING: u8 = 0;
const STATE_ACTIVE: u8 = 1;
const STATE_UNAVAILABLE: u8 = 2;
const STATE_FALLBACK: u8 = 3;
const STATE_FAILED: u8 = 4;

static SCREEN_LOCK: AtomicU8 = AtomicU8::new(STATE_PENDING);
static SLEEP_SIGNAL: AtomicU8 = AtomicU8::new(STATE_PENDING);
static CONTENT_PROTECTION: AtomicU8 = AtomicU8::new(STATE_PENDING);
static DEBUGGER_ATTACH: AtomicU8 = AtomicU8::new(STATE_PENDING);

fn store(slot: &AtomicU8, state: CheckState) {
    let value = match state {
        CheckState::Pending => STATE_PENDING,
        CheckState::Active => STATE_ACTIVE,
        CheckState::Unavailable => STATE_UNAVAILABLE,
        CheckState::Fallback => STATE_FALLBACK,
        CheckState::Failed => STATE_FAILED,
    };
    slot.store(value, Ordering::Relaxed);
}

fn load(slot: &AtomicU8) -> CheckState {
    match slot.load(Ordering::Relaxed) {
        STATE_ACTIVE => CheckState::Active,
        STATE_UNAVAILABLE => CheckState::Unavailable,
        STATE_FALLBACK => CheckState::Fallback,
        STATE_FAILED => CheckState::Failed,
        _ => CheckState::Pending,
    }
}

pub(crate) fn store_screen_lock(state: CheckState) {
    store(&SCREEN_LOCK, state);
}

pub(crate) fn store_sleep(state: CheckState) {
    store(&SLEEP_SIGNAL, state);
}

/// The screen-lock subscription recorded for this process.
#[must_use]
pub fn screen_lock_state() -> CheckState {
    load(&SCREEN_LOCK)
}

/// The sleep subscription recorded for this process.
#[must_use]
pub fn sleep_state() -> CheckState {
    load(&SLEEP_SIGNAL)
}

/// Remember whether the real window's capture exclusion was accepted.
pub fn record_content_protection(requested: bool) {
    store(
        &CONTENT_PROTECTION,
        if content_protection_supported() {
            if requested {
                CheckState::Active
            } else {
                CheckState::Failed
            }
        } else {
            CheckState::Unavailable
        },
    );
}

/// The capture-exclusion flag recorded for this process.
#[must_use]
pub fn content_protection_state() -> CheckState {
    if !content_protection_supported() {
        CheckState::Unavailable
    } else {
        load(&CONTENT_PROTECTION)
    }
}

/// The debugger-attach call recorded by [`disable_core_dumps_and_ptrace`].
#[must_use]
pub fn debugger_attach_state() -> CheckState {
    load(&DEBUGGER_ATTACH)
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
        #[cfg(target_os = "macos")]
        {
            use arboard::SetExtApple;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.to_string())
                .map_err(|_| PlatformError)
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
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

/// Disable core dumps, and refuse a debugger where the platform allows it.
///
/// Linux sets `PR_SET_DUMPABLE` to 0. That refuses core dumps and refuses
/// `ptrace` from another user. Root can still attach.
///
/// macOS sets `RLIMIT_CORE` to 0 and calls `ptrace(PT_DENY_ATTACH)`. The limit
/// stops this process from writing a core file. `PT_DENY_ATTACH` is best-effort:
/// a process that is already root, or that was attached before this call, can
/// still read the address space. There is no `notify` or IOKit subscription
/// here.
///
/// Windows has neither call. Windows Error Reporting can still write a dump
/// when LocalDumps is enabled. Windows content protection is separate.
///
/// # Errors
///
/// Returns an error when the platform call fails.
pub fn disable_core_dumps_and_ptrace() -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes a single integer flag. No pointers are passed.
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if result != 0 {
            store(&DEBUGGER_ATTACH, CheckState::Failed);
            return Err(PlatformError);
        }
        store(&DEBUGGER_ATTACH, CheckState::Active);
    }
    #[cfg(target_os = "macos")]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a local `rlimit`. `setrlimit` only changes this
        // process's `RLIMIT_CORE`.
        let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
        if result != 0 {
            store(&DEBUGGER_ATTACH, CheckState::Failed);
            return Err(PlatformError);
        }
        // SAFETY: `PT_DENY_ATTACH` takes the request code and zeros. `addr` is
        // null. The call marks this process so a later attach fails.
        let result = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if result != 0 {
            store(&DEBUGGER_ATTACH, CheckState::Failed);
            return Err(PlatformError);
        }
        store(&DEBUGGER_ATTACH, CheckState::Active);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        store(&DEBUGGER_ATTACH, CheckState::Unavailable);
    }
    Ok(())
}

/// Whether core dumps are disabled in this process right now.
///
/// Linux reads `Dumpable` from `/proc/self/status`. macOS reads `RLIMIT_CORE`.
/// Windows has no equivalent call.
#[must_use]
pub fn core_dumps_disabled() -> CheckState {
    #[cfg(target_os = "linux")]
    {
        // `Dumpable` is not in `/proc/self/status` on every kernel. The prctl
        // read is the value the kernel will use.
        // SAFETY: PR_GET_DUMPABLE takes no pointers. The return is 0, 1, or 2.
        let result = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        if result == 0 {
            CheckState::Active
        } else {
            CheckState::Failed
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `limit` is a local `rlimit`. `getrlimit` only reads this process.
        let result = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
        if result == 0 && limit.rlim_cur == 0 {
            CheckState::Active
        } else {
            CheckState::Failed
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        CheckState::Unavailable
    }
}

/// Which clipboard session a successful open would use.
///
/// On Linux, arboard prefers Wayland when `WAYLAND_DISPLAY` is set and falls
/// back to X11 when that connection fails. A value of `wayland` here means
/// Wayland is the only display variable, so a successful open cannot be the
/// X11 fallback.
#[must_use]
pub fn clipboard_backend() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|value| !value.is_empty());
        let x11 = std::env::var_os("DISPLAY").is_some_and(|value| !value.is_empty());
        match (wayland, x11) {
            (true, false) => "wayland",
            (false, true) => "x11",
            (true, true) => "wayland-or-x11",
            (false, false) => "unavailable",
        }
    }
    #[cfg(windows)]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        "unavailable"
    }
}

/// What a clipboard exclusion probe observed. The probe text is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardProbe {
    /// `set_secret` returned success, which is the exclusion call.
    pub exclusion_called: bool,
    /// The value written was read back.
    pub roundtrip: bool,
    /// After `clear`, that value was gone.
    pub cleared: bool,
    /// [`clipboard_backend`] at the time of the call.
    pub backend: &'static str,
}

/// Write a non-secret marker, request history exclusion, then clear it.
///
/// This replaces the current clipboard text. The status screen does not call it.
#[must_use]
pub fn probe_clipboard() -> ClipboardProbe {
    let backend = clipboard_backend();
    let mut clipboard = match SystemClipboard::open() {
        Ok(clipboard) => clipboard,
        Err(_) => {
            return ClipboardProbe {
                exclusion_called: false,
                roundtrip: false,
                cleared: false,
                backend,
            };
        }
    };
    // Not a user secret. It is compared in memory and never printed.
    let marker = "hushbox-clipboard-probe";
    if clipboard.set_secret(marker).is_err() {
        return ClipboardProbe {
            exclusion_called: false,
            roundtrip: false,
            cleared: false,
            backend,
        };
    }
    let roundtrip = clipboard.read().ok().flatten().as_deref() == Some(marker);
    let cleared = match clipboard.clear() {
        Ok(()) => clipboard.read().ok().flatten().as_deref() != Some(marker),
        Err(_) => false,
    };
    ClipboardProbe {
        exclusion_called: true,
        roundtrip,
        cleared,
        backend,
    }
}

/// Try the capture-exclusion call on a temporary window.
///
/// Linux reports [`CheckState::Unavailable`]. The desktop shell records the
/// real window separately with [`record_content_protection`].
#[must_use]
pub fn probe_content_protection() -> CheckState {
    if !content_protection_supported() {
        store(&CONTENT_PROTECTION, CheckState::Unavailable);
        return CheckState::Unavailable;
    }
    #[cfg(windows)]
    let state = if windows::probe_content_protection() {
        CheckState::Active
    } else {
        CheckState::Failed
    };
    #[cfg(target_os = "macos")]
    let state = macos::probe_content_protection();
    #[cfg(not(any(windows, target_os = "macos")))]
    let state = CheckState::Failed;
    store(&CONTENT_PROTECTION, state);
    state
}

/// Whether the system bus used for logind is reachable. Other systems have none.
#[must_use]
pub fn system_bus_state() -> CheckState {
    #[cfg(target_os = "linux")]
    {
        if dbus::blocking::Connection::new_system().is_ok() {
            CheckState::Active
        } else {
            CheckState::Unavailable
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        CheckState::Unavailable
    }
}

/// Whether a lock or sleep signal should lock the vault.
///
/// `PrepareForSleep` locks only when the boolean says sleep is starting.
/// Windows `PBT_APMSUSPEND` and macOS `NSWorkspaceWillSleepNotification` are
/// themselves the start of sleep. Unlock and wake signals do not lock again
/// and do not unlock.
pub fn os_event_should_lock(interface_member: &str, starting_sleep: Option<bool>) -> bool {
    match interface_member {
        "Lock" | "WTS_SESSION_LOCK" | "com.apple.screenIsLocked" => true,
        "PrepareForSleep" => starting_sleep.unwrap_or(false),
        "PBT_APMSUSPEND" | "NSWorkspaceWillSleepNotification" => true,
        _ => false,
    }
}

/// Listen for sleep and session-lock signals.
///
/// Linux uses logind on the system bus. The thread is not started when that
/// bus is missing. Windows registers `WTS_SESSION_LOCK` and a suspend
/// notification on a hidden window. macOS registers `com.apple.screenIsLocked`
/// and `NSWorkspaceWillSleepNotification` on the calling thread, which is the
/// main thread when Tauri starts. The inactivity timer and the wall-clock jump
/// check still run on every system.
pub fn spawn_os_lock_watcher(on_lock: impl Fn() + Send + Sync + 'static) {
    #[cfg(target_os = "linux")]
    {
        let on_lock = Arc::new(on_lock);
        let Ok(connection) = dbus::blocking::Connection::new_system() else {
            store_screen_lock(CheckState::Fallback);
            store_sleep(CheckState::Fallback);
            return;
        };
        if !arm_logind(&connection, &on_lock) {
            store_screen_lock(CheckState::Failed);
            store_sleep(CheckState::Failed);
            return;
        }
        store_screen_lock(CheckState::Active);
        store_sleep(CheckState::Active);
        let _ = std::thread::Builder::new()
            .name("vault-session-lock".to_string())
            .spawn(move || loop {
                let _ = connection.process(Duration::from_secs(1));
            });
    }
    #[cfg(windows)]
    {
        windows::spawn(on_lock);
    }
    #[cfg(target_os = "macos")]
    {
        macos::install(on_lock);
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = on_lock;
        store_screen_lock(CheckState::Fallback);
        store_sleep(CheckState::Fallback);
    }
}

/// Register the lock and sleep matches, then drop them.
///
/// The desktop shell uses [`spawn_os_lock_watcher`] instead, which keeps the
/// subscription. This is the check `--selftest` runs.
pub fn probe_lock_signals() -> (CheckState, CheckState) {
    #[cfg(target_os = "linux")]
    {
        let Ok(connection) = dbus::blocking::Connection::new_system() else {
            store_screen_lock(CheckState::Fallback);
            store_sleep(CheckState::Fallback);
            return (CheckState::Fallback, CheckState::Fallback);
        };
        let noop = Arc::new(|| {});
        let state = if arm_logind(&connection, &noop) {
            (CheckState::Active, CheckState::Active)
        } else {
            (CheckState::Failed, CheckState::Failed)
        };
        drop(connection);
        store_screen_lock(state.0);
        store_sleep(state.1);
        state
    }
    #[cfg(windows)]
    {
        let state = windows::probe();
        store_screen_lock(state.0);
        store_sleep(state.1);
        state
    }
    #[cfg(target_os = "macos")]
    {
        let state = macos::probe();
        store_screen_lock(state.0);
        store_sleep(state.1);
        state
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        store_screen_lock(CheckState::Fallback);
        store_sleep(CheckState::Fallback);
        (CheckState::Fallback, CheckState::Fallback)
    }
}

#[cfg(target_os = "linux")]
fn arm_logind(
    connection: &dbus::blocking::Connection,
    on_lock: &Arc<impl Fn() + Send + Sync + 'static>,
) -> bool {
    use dbus::message::MatchRule;
    let lock_callback = Arc::clone(on_lock);
    let lock = connection.add_match(
        MatchRule::new_signal("org.freedesktop.login1.Session", "Lock"),
        move |_: (), _: &dbus::blocking::Connection, _: &dbus::Message| {
            if os_event_should_lock("Lock", None) {
                lock_callback();
            }
            true
        },
    );
    let sleep_callback = Arc::clone(on_lock);
    let sleep = connection.add_match(
        MatchRule::new_signal("org.freedesktop.login1.Manager", "PrepareForSleep"),
        move |(starting,): (bool,), _: &dbus::blocking::Connection, _: &dbus::Message| {
            if os_event_should_lock("PrepareForSleep", Some(starting)) {
                sleep_callback();
            }
            true
        },
    );
    lock.is_ok() && sleep.is_ok()
}

/// Write the self-test report to the parent console.
///
/// A Windows GUI-subsystem process does not keep the Rust stdout handle attached
/// to the caller. This writes the same lines to the standard output handle.
pub fn write_selftest_report(lines: &[String]) {
    #[cfg(not(windows))]
    {
        for line in lines {
            println!("{line}");
        }
    }
    #[cfg(windows)]
    {
        write_windows_report(lines);
    }
}

#[cfg(windows)]
fn write_windows_report(lines: &[String]) {
    use std::io::Write;
    use std::os::windows::io::FromRawHandle;
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const FILE_TYPE_PIPE: u32 = 3;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(kind: u32) -> *mut core::ffi::c_void;
        fn GetFileType(handle: *mut core::ffi::c_void) -> u32;
    }
    let existing = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    // A redirected pipe is already the caller's stdout. Attaching a console
    // would replace it and the report would not reach CI.
    if (unsafe { GetFileType(existing) }) != FILE_TYPE_PIPE {
        unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
    }
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if handle.is_null() || handle == usize::MAX as *mut core::ffi::c_void {
        return;
    }
    // SAFETY: the handle is this process's standard output. Forgetting the
    // file leaves it open; closing it would close the parent's pipe.
    let mut output = unsafe { std::fs::File::from_raw_handle(handle) };
    for line in lines {
        let _ = writeln!(output, "{line}");
    }
    let _ = output.flush();
    std::mem::forget(output);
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
