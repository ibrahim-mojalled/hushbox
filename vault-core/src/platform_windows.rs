//! Windows session-lock and suspend subscriptions.
//!
//! The calls are `WTSRegisterSessionNotification`,
//! `RegisterSuspendResumeNotification`, and `SetWindowDisplayAffinity`.
//! No extra crate is linked for them.
#![allow(clippy::upper_case_acronyms)] // Win32 names: HWND, DWORD, and the rest.

use std::sync::Arc;
use std::time::Duration;

use super::CheckState;

type HWND = *mut core::ffi::c_void;
type BOOL = i32;
type DWORD = u32;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;
type UINT = u32;
type HPOWERNOTIFY = *mut core::ffi::c_void;

const WM_DESTROY: UINT = 0x0002;
const WM_POWERBROADCAST: UINT = 0x0218;
const WM_WTSSESSION_CHANGE: UINT = 0x02B1;
const WTS_SESSION_LOCK: WPARAM = 0x7;
const PBT_APMSUSPEND: WPARAM = 0x0004;
const NOTIFY_FOR_THIS_SESSION: DWORD = 0;
const DEVICE_NOTIFY_WINDOW_HANDLE: DWORD = 0;
const WDA_EXCLUDEFROMCAPTURE: DWORD = 0x00000011;
const ERROR_CLASS_ALREADY_EXISTS: DWORD = 1410;
const GWLP_USERDATA: i32 = -21;

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: HWND,
    message: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
    time: DWORD,
    pt: Point,
}

#[repr(C)]
struct WndClass {
    style: UINT,
    wnd_proc: Option<unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT>,
    cls_extra: i32,
    wnd_extra: i32,
    instance: HWND,
    icon: HWND,
    cursor: HWND,
    background: HWND,
    menu_name: *const u16,
    class_name: *const u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> HWND;
    fn GetLastError() -> DWORD;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WndClass) -> u16;
    fn CreateWindowExW(
        ex_style: DWORD,
        class_name: *const u16,
        window_name: *const u16,
        style: DWORD,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: HWND,
        menu: HWND,
        instance: HWND,
        param: *mut core::ffi::c_void,
    ) -> HWND;
    fn DestroyWindow(hwnd: HWND) -> BOOL;
    fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
    fn GetMessageW(msg: *mut Msg, hwnd: HWND, min: UINT, max: UINT) -> BOOL;
    fn TranslateMessage(msg: *const Msg) -> BOOL;
    fn DispatchMessageW(msg: *const Msg) -> LRESULT;
    fn SetWindowLongPtrW(hwnd: HWND, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: HWND, index: i32) -> isize;
    fn RegisterSuspendResumeNotification(recipient: HWND, flags: DWORD) -> HPOWERNOTIFY;
    fn UnregisterSuspendResumeNotification(handle: HPOWERNOTIFY) -> BOOL;
    fn SetWindowDisplayAffinity(hwnd: HWND, affinity: DWORD) -> BOOL;
    fn GetWindowDisplayAffinity(hwnd: HWND, affinity: *mut DWORD) -> BOOL;
}

#[link(name = "wtsapi32")]
unsafe extern "system" {
    fn WTSRegisterSessionNotification(hwnd: HWND, flags: DWORD) -> BOOL;
    fn WTSUnRegisterSessionNotification(hwnd: HWND) -> BOOL;
}

struct Hook {
    on_lock: Arc<dyn Fn() + Send + Sync>,
}

struct HiddenWindow {
    hwnd: HWND,
}

impl HiddenWindow {
    fn destroy(self) {
        // SAFETY: `hwnd` was returned by `CreateWindowExW` in this process.
        unsafe { DestroyWindow(self.hwnd) };
    }
}

/// Register both subscriptions on a temporary window, then remove them.
pub(super) fn probe() -> (CheckState, CheckState) {
    let Some(window) = create_window(0) else {
        return (CheckState::Failed, CheckState::Failed);
    };
    let screen = if session_registered(window.hwnd) {
        unsafe { WTSUnRegisterSessionNotification(window.hwnd) };
        CheckState::Active
    } else {
        CheckState::Failed
    };
    let sleep = match suspend_registered(window.hwnd) {
        Some(handle) => {
            unsafe { UnregisterSuspendResumeNotification(handle) };
            CheckState::Active
        }
        None => CheckState::Failed,
    };
    window.destroy();
    (screen, sleep)
}

/// Keep the subscriptions for the life of the process and run their queue.
pub(super) fn spawn(on_lock: impl Fn() + Send + Sync + 'static) {
    let (sender, receiver) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new()
        .name("vault-session-lock".to_string())
        .spawn(move || watcher(on_lock, sender));
    if started.is_err() {
        super::store_screen_lock(CheckState::Failed);
        super::store_sleep(CheckState::Failed);
        return;
    }
    match receiver.recv_timeout(Duration::from_secs(2)) {
        Ok((screen, sleep)) => {
            super::store_screen_lock(screen);
            super::store_sleep(sleep);
        }
        Err(_) => {
            super::store_screen_lock(CheckState::Failed);
            super::store_sleep(CheckState::Failed);
        }
    }
}

fn watcher(
    on_lock: impl Fn() + Send + Sync + 'static,
    sender: std::sync::mpsc::Sender<(CheckState, CheckState)>,
) {
    let hook = Box::into_raw(Box::new(Hook {
        on_lock: Arc::new(on_lock),
    }));
    let Some(window) = create_window(hook as isize) else {
        drop(unsafe { Box::from_raw(hook) });
        let _ = sender.send((CheckState::Failed, CheckState::Failed));
        return;
    };
    let screen_ok = session_registered(window.hwnd);
    let sleep_handle = suspend_registered(window.hwnd);
    let screen = if screen_ok {
        CheckState::Active
    } else {
        CheckState::Failed
    };
    let sleep = if sleep_handle.is_some() {
        CheckState::Active
    } else {
        CheckState::Failed
    };
    let _ = sender.send((screen, sleep));
    if !screen_ok && sleep_handle.is_none() {
        window.destroy();
        return;
    }
    let mut message = Msg {
        hwnd: std::ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: Point { x: 0, y: 0 },
    };
    loop {
        // SAFETY: `message` is a local `MSG`. A null window reads this thread's queue.
        let status = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
        if status == 0 || status == -1 {
            break;
        }
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    if screen_ok {
        unsafe { WTSUnRegisterSessionNotification(window.hwnd) };
    }
    if let Some(handle) = sleep_handle {
        unsafe { UnregisterSuspendResumeNotification(handle) };
    }
    window.destroy();
}

fn session_registered(hwnd: HWND) -> bool {
    // SAFETY: `hwnd` is a window this process created. The flag selects this session.
    (unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) }) != 0
}

fn suspend_registered(hwnd: HWND) -> Option<HPOWERNOTIFY> {
    // SAFETY: `hwnd` is the recipient. A null return means the call was refused.
    let handle = unsafe { RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) };
    if handle.is_null() {
        None
    } else {
        Some(handle)
    }
}

/// Ask Windows to exclude a temporary window from capture, then read the flag back.
pub(super) fn probe_content_protection() -> bool {
    let Some(window) = create_window(0) else {
        return false;
    };
    // SAFETY: `hwnd` is local. `0x11` is `WDA_EXCLUDEFROMCAPTURE`.
    let set = (unsafe { SetWindowDisplayAffinity(window.hwnd, WDA_EXCLUDEFROMCAPTURE) }) != 0;
    let mut affinity = 0u32;
    let read = (unsafe { GetWindowDisplayAffinity(window.hwnd, &mut affinity) }) != 0;
    window.destroy();
    set && read && affinity == WDA_EXCLUDEFROMCAPTURE
}

fn create_window(userdata: isize) -> Option<HiddenWindow> {
    let class_name = wide("HushboxSessionLock");
    // SAFETY: a null module name returns this process's executable module.
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    if instance.is_null() {
        return None;
    }
    let class = WndClass {
        style: 0,
        wnd_proc: Some(wnd_proc),
        cls_extra: 0,
        wnd_extra: 0,
        instance,
        icon: std::ptr::null_mut(),
        cursor: std::ptr::null_mut(),
        background: std::ptr::null_mut(),
        menu_name: std::ptr::null(),
        class_name: class_name.as_ptr(),
    };
    // SAFETY: `class` points at a local `WNDCLASSW` whose strings outlive the call.
    let atom = unsafe { RegisterClassW(&class) };
    if atom == 0 && (unsafe { GetLastError() }) != ERROR_CLASS_ALREADY_EXISTS {
        return None;
    }
    let title = wide("Hushbox");
    // SAFETY: the class was registered in this process. The window is not shown.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    if userdata != 0 {
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, userdata) };
    }
    Some(HiddenWindow { hwnd })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_WTSSESSION_CHANGE && wparam == WTS_SESSION_LOCK {
        fire(hwnd);
        return 0;
    }
    if msg == WM_POWERBROADCAST && wparam == PBT_APMSUSPEND {
        fire(hwnd);
        // TRUE: the suspend may continue.
        return 1;
    }
    if msg == WM_DESTROY {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        if ptr != 0 {
            drop(Box::from_raw(ptr as *mut Hook));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn fire(hwnd: HWND) {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if ptr == 0 {
        return;
    }
    let hook = unsafe { &*(ptr as *const Hook) };
    let callback = Arc::clone(&hook.on_lock);
    // The window thread must not take the session mutex. A command on the UI
    // thread may already hold it.
    let _ = std::thread::Builder::new()
        .name("vault-os-lock".to_string())
        .spawn(move || callback());
}
