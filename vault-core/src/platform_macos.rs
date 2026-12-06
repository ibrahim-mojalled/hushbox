//! macOS screen-lock and sleep subscriptions, and the capture-exclusion probe.
//!
//! Screen lock is the distributed notification `com.apple.screenIsLocked`.
//! Sleep is `NSWorkspaceWillSleepNotification`. Both stay installed on the
//! main run loop. The clock-jump check still runs.
//!
//! `objc2` 0.6.5, `objc2-foundation` 0.3.2, and `objc2-app-kit` 0.3.2 are the
//! same versions Tauri already links. Their features are the window and
//! notification classes used here. They do not add a network client.

use std::sync::{Arc, Mutex, OnceLock};

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{define_class, msg_send, sel, ClassType, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSWindow,
    NSWindowSharingType, NSWindowStyleMask, NSWorkspace, NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationSuspensionBehavior, NSPoint,
    NSRect, NSSize, NSString,
};

use super::CheckState;

static LOCK_HOOK: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);
static OBSERVER: OnceLock<Retained<HushboxLockObserver>> = OnceLock::new();

define_class!(
    #[unsafe(super(NSObject))]
    struct HushboxLockObserver;

    impl HushboxLockObserver {
        #[unsafe(method(hushboxSleep:))]
        fn hushbox_sleep(&self, _notification: &NSNotification) {
            dispatch_lock();
        }

        #[unsafe(method(hushboxScreenLock:))]
        fn hushbox_screen_lock(&self, _notification: &NSNotification) {
            dispatch_lock();
        }
    }
);

fn dispatch_lock() {
    let hook = LOCK_HOOK.lock().ok().and_then(|guard| guard.clone());
    if let Some(hook) = hook {
        let _ = std::thread::Builder::new()
            .name("vault-os-lock".to_string())
            .spawn(move || hook());
    }
}

/// Subscribe for the life of the process. Tauri calls this on the main thread.
pub(super) fn install(on_lock: impl Fn() + Send + Sync + 'static) {
    if MainThreadMarker::new().is_none() {
        super::store_screen_lock(CheckState::Failed);
        super::store_sleep(CheckState::Failed);
        return;
    }
    if LOCK_HOOK
        .lock()
        .ok()
        .and_then(|mut guard| {
            *guard = Some(Arc::new(on_lock));
            Some(())
        })
        .is_none()
    {
        super::store_screen_lock(CheckState::Failed);
        super::store_sleep(CheckState::Failed);
        return;
    }
    match subscribe(false) {
        Ok(()) => {
            super::store_screen_lock(CheckState::Active);
            super::store_sleep(CheckState::Active);
        }
        Err(()) => {
            super::store_screen_lock(CheckState::Failed);
            super::store_sleep(CheckState::Failed);
        }
    }
}

/// Register both notifications and then remove them.
pub(super) fn probe() -> (CheckState, CheckState) {
    // `cargo test` calls this off the main thread. That is not a refused
    // subscription. The clock jump still covers lock and sleep.
    if MainThreadMarker::new().is_none() {
        return (CheckState::Fallback, CheckState::Fallback);
    }
    match subscribe(true) {
        Ok(()) => (CheckState::Active, CheckState::Active),
        Err(()) => (CheckState::Failed, CheckState::Failed),
    }
}

fn subscribe(remove_after: bool) -> Result<(), ()> {
    let observer = observer()?;
    let observer_ref = as_object(observer);
    let screen_name = NSString::from_str("com.apple.screenIsLocked");
    let distributed = NSDistributedNotificationCenter::defaultCenter();
    unsafe {
        distributed.addObserver_selector_name_object_suspensionBehavior(
            observer_ref,
            sel!(hushboxScreenLock:),
            Some(&*screen_name),
            None,
            NSNotificationSuspensionBehavior::DeliverImmediately,
        );
    }
    let workspace = NSWorkspace::sharedWorkspace();
    let center = workspace.notificationCenter();
    let sleep_name = unsafe { NSWorkspaceWillSleepNotification };
    unsafe {
        center.addObserver_selector_name_object(
            observer_ref,
            sel!(hushboxSleep:),
            Some(sleep_name),
            None,
        );
    }
    if remove_after {
        unsafe {
            distributed.removeObserver_name_object(observer_ref, Some(&*screen_name), None);
            center.removeObserver_name_object(observer_ref, Some(sleep_name), None);
        }
    }
    Ok(())
}

fn as_object(observer: &HushboxLockObserver) -> &AnyObject {
    // SAFETY: the observer is an Objective-C object, which is an `AnyObject`.
    unsafe { &*std::ptr::from_ref(observer).cast::<AnyObject>() }
}

fn observer() -> Result<&'static Retained<HushboxLockObserver>, ()> {
    if let Some(existing) = OBSERVER.get() {
        return Ok(existing);
    }
    let created: Retained<HushboxLockObserver> =
        unsafe { msg_send![HushboxLockObserver::class(), new] };
    let _ = OBSERVER.set(created);
    OBSERVER.get().ok_or(())
}

/// Create a borderless window, set sharing to none, and read the value back.
///
/// A caller that is not on the main thread gets [`CheckState::Unavailable`].
/// AppKit only allows this allocation there, and a unit test is not.
pub(super) fn probe_content_protection() -> CheckState {
    let Some(marker) = MainThreadMarker::new() else {
        return CheckState::Unavailable;
    };
    let app = NSApplication::sharedApplication(marker);
    let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1.0, 1.0));
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(marker),
            rect,
            NSWindowStyleMask::Borderless,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    window.setSharingType(NSWindowSharingType::None);
    if window.sharingType() == NSWindowSharingType::None {
        CheckState::Active
    } else {
        CheckState::Failed
    }
}
