# Hushbox security

Hushbox is a single-user desktop app. There is no server, account, or network client. The threat model is someone who can read or replace the file, and someone who can run code on the machine while Hushbox is unlocked.

`vault.wrap.master.v1`, `vault.wrap.recovery.v1`, `vault.entry.v1`, `vault.blob.v1`, and `vault.keyfile.v1` are protocol identifiers kept for compatibility, not branding. The file format version stays 1.

## What the file protects

A random 256-bit data key encrypts every entry and every attachment with XChaCha20-Poly1305. A unique 24-byte nonce is stored with each ciphertext. Associated data binds the ciphertext to its row id and the format version, so a copied row does not decrypt under a different id.

The data key is wrapped twice:

- A key-encryption key from the master password, via Argon2id. The header stores the salt and the memory, iteration, and lane counts. A release build refuses parameters below 128 MiB and 3 iterations. A wrong password fails the same way a tampered wrap fails: the authenticator does not match.
- A random 256-bit recovery key, used directly as a wrapping key. It is shown once, as grouped Base32 plus an 8-character checksum. It is not written to the file.

## Key file

A file can require a key file. The file is 32 random bytes written to a path the user chooses. That path is not stored. Before Argon2 runs, the file is reduced to 32 bytes:

`SHA-256("vault.keyfile.v1\0" || length as 8 little-endian bytes || file bytes)`

Files larger than 1 MiB are refused. The length is a fixed-width integer so two different files cannot be arranged into the same hash input.

That digest is the Argon2 secret. The header only records that a key file is required.

The recovery key does not use the key file. Anyone who has the recovery key can open the file without the key file and without the master password.

## Password changes and old backups

Changing the master password, or replacing the recovery key, can re-wrap the same data key. The rows stay as they are. Every backup made before that change still opens with the old password or the old recovery key, and it still contains the same secrets.

The alternative is to rotate the data key. Any action that generates a new recovery key shows that key first: replacing the recovery key, rotating the data key with the same password, or changing the password and rotating the data key. The last group of that key has to be typed back. A mismatch, or locking before the match, writes nothing, and the previous password and recovery key still open the file. After the group matches, a recovery-key replacement writes the new wrap. A data-key rotation takes a snapshot, then in one SQLite transaction re-encrypts every entry and attachment under a new data key and replaces both wraps. Before that transaction commits, Hushbox reads the new rows and both wraps back and checks that they decrypt. If the check fails, the transaction rolls back and the file is unchanged. The current file then needs the new password or the new recovery key. Backups taken before the rotation are unchanged: they still open with the old password and the old recovery key, because they still hold the old data key. After a rotation, Hushbox can delete the `.bak.*` and `.daily.*` files from before that rotation. Later snapshots are kept. Each snapshot file contains a random 16-byte stamp. Deletion matches that stamp, so a renamed snapshot is still removed. The match does not use a Unix inode or a Windows file index.

## Daily snapshots and rollback

Backups are on unless Settings turns them off. The folder and the counts are stored in the vault file. The defaults are five rolling copies and seven daily copies, beside the file. Edits keep `name.hushbox.bak.1` through `name.hushbox.bak.N`. The first open of a UTC day also writes `name.hushbox.daily.YYYY-MM-DD` when daily copies are on. The lock file stays beside the vault: `name.hushbox.lock`. Later edits do not replace the day's snapshot. Copies are written only while Hushbox is open. A missing folder does not block a save.

None of this is an undo log inside the app. Restoring a backup means replacing the `.hushbox` file. The format also cannot tell that the whole file was replaced with an older copy. Per-row authentication stops swapped rows. It does not stop whole-file rollback.

## What this does not stop

- Malware, or a person, on the machine while Hushbox is unlocked can read the decrypted entries.
- Losing both the master password and the recovery key loses the data. There is no third way in.
- Losing the key file is recoverable only with the recovery key. The password alone is not enough when the file requires a key file.
- The database shows row counts, ciphertext sizes, and `updated_at`. Names, usernames, and file names are inside the ciphertext.
- The lock file is an advisory OS lock. It stops a second Hushbox process. It does not stop another program from reading the file.
- Keys are zeroized when dropped. `mlock` on Linux and `VirtualLock` on Windows were evaluated and left unused. `secrecy` zeroizes on drop and does not lock pages. Locking the 32-byte keys would leave decrypted entries in ordinary strings, the SQLite page cache, and the webview. The Argon2id working set is 128 MiB, larger than a normal unprivileged `RLIMIT_MEMLOCK`, so locking that buffer fails; `VirtualLock` has the same kind of working-set limit. Neither call stops hibernation from writing RAM to disk. Swap and hibernation can still capture keys.
- A clipboard manager may keep its own history even when the table below says an exclusion is set. Hushbox still clears the clipboard on lock and on exit when it still holds the value it copied.
- Unix builds flush the parent directory after a new file is renamed into place. Windows cannot open a directory and `sync_all` it through `std::fs::File`. The file itself is flushed, and a crash can still lose the directory entry until Windows writes its metadata.
- Suspend is also detected by comparing the wall clock with a monotonic clock. A jump larger than 15 seconds locks Hushbox.
- Minimize locks Hushbox only when that option is turned on. It is off by default.
- The webview capability lists Hushbox's commands and the lock event. It does not list dialog, clipboard, filesystem, shell, http, or opener permissions. Dialogs run in Rust. Copy runs in Rust. The webview cannot supply a file path, a key-file path, or an attachment path. The `devtools` feature is not enabled.
- `tauri-plugin-dialog` links `tauri-plugin-fs` so the Rust dialog can return a path. The shell does not register the filesystem plugin, and the capability does not grant it, so the page cannot call filesystem commands.
- Both deny policies check `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, and `x86_64-apple-darwin`. On those targets reqwest, hyper, ureq, curl, and attohttpc stay banned. Tauri pulls reqwest only for Android and iOS, which this app does not build. `cargo tree -i tauri-plugin-fs -p vault-app` shows it is reached only through `tauri-plugin-dialog`. Licenses added for that Tauri graph, and not for `vault-core`, are MPL-2.0 (cssparser and dirs, via tauri-utils and wry) and Apache-2.0 WITH LLVM-exception (target-lexicon, via Tauri's cfg-expr).

## What each operating system does

These calls live in `vault-core/src/platform.rs`. Windows session and suspend calls are in `platform_windows.rs`. macOS notifications are in `platform_macos.rs` and use `objc2` 0.6.5, `objc2-foundation` 0.3.2, and `objc2-app-kit` 0.3.2, the same versions Tauri already links. No other crate was added. The Windows and macOS rows have not been executed in this workspace. CI installs the package and runs `hushbox --selftest` on `ubuntu-latest`, `ubuntu-22.04`, `windows-latest`, `windows-2022`, `macos-latest`, and `macos-15-intel`. That run had not happened when this file was written.

On this Linux machine the library self-test, with the system bus up, reported `core_dumps: disabled`, `debugger_attach: other-user denied`, `screen_lock: subscribed`, `sleep: subscribed`, and `system_bus: present`. `PR_GET_DUMPABLE` is how core dumps are checked, because this kernel does not print `Dumpable` in `/proc/self/status`.

The same library self-test with `DBUS_SYSTEM_BUS_ADDRESS` pointed at a socket that does not exist reported `system_bus: absent`, `screen_lock: clock-jump fallback`, `sleep: clock-jump fallback`, and `result: ok`. The vault file still opened.

Linux clipboard behavior depends on which display variable is set. With only `DISPLAY`, the call is X11: `x-kde-passwordManagerHint` is set and the CLIPBOARD selection is cleared. PRIMARY is not used. That call was made under Xvfb on this machine, with `WAYLAND_DISPLAY` unset: the exclusion call succeeded, the marker was read back, and clear removed it. With only `WAYLAND_DISPLAY`, the call is Wayland: arboard uses the data-control protocol and the same hint. A compositor without that protocol cannot accept the call. When both variables are set, Wayland is tried first and X11 is the fallback. No Wayland compositor was available here, so the Wayland call was not made. The Linux CI job runs it under headless `sway`.

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Core dumps | `prctl(PR_SET_DUMPABLE, 0)` refuses a core file | Not disabled. If LocalDumps is set, Windows Error Reporting can write a dump after `panic = "abort"` | `setrlimit(RLIMIT_CORE, 0)` |
| Debugger | The same `prctl` refuses `ptrace` from another user. Root can still attach | No equivalent call | `ptrace(PT_DENY_ATTACH)`. Root can bypass it, and a debugger that attached first is not detached |
| Sleep | logind `PrepareForSleep` when the system bus is up, plus the clock jump. If the system bus is missing, only the clock jump runs and the file still opens | `RegisterSuspendResumeNotification` for suspend, plus the clock jump. A real sleep was not observed in this workspace | `NSWorkspaceWillSleepNotification`, plus the clock jump. A real sleep was not observed in this workspace |
| Screen lock | logind session `Lock` when the system bus is up. If the bus is missing, screen lock does not lock the vault; the clock jump still does | `WTSRegisterSessionNotification` for `WTS_SESSION_LOCK`. Unlock does not open the vault. A real Win+L was not observed in this workspace | Distributed notification `com.apple.screenIsLocked`. A real lock screen was not observed in this workspace |
| Clipboard history | `x-kde-passwordManagerHint` | `ExcludeClipboardContentFromMonitorProcessing` (history and cloud clipboard). The narrower flags are not also set | `org.nspasteboard.ConcealedType` through arboard's `SetExtApple::exclude_from_history`. That type is an unofficial convention. A manager that ignores it keeps the copy |
| Screen capture | No content protection. A screenshot of an unlocked window works | `WDA_EXCLUDEFROMCAPTURE` | `NSWindowSharingType::None` through Tauri's `set_content_protected` |
| Uninstall | Removing the `.deb` or deleting the AppImage does not delete a `.hushbox` file | NSIS is per-user. `windows/hooks.nsh` forces the "delete app data" checkbox off, so uninstall does not remove `%APPDATA%\com.hushbox.vault` or `%LOCALAPPDATA%\com.hushbox.vault`. MSI removes installed files only. Neither deletes a `.hushbox` file | Deleting or replacing `Hushbox.app` does not delete a `.hushbox` file |
| Startup entry | None | None. The NSIS template does not write `HKCU\...\Run` | None |

## Installers

The `.deb`, AppImage, NSIS, MSI, and `.dmg` packages are unsigned unless the signing secrets in `README.md` are set on the release workflow. An unsigned installer is not proof that the file matches this source. A person who can replace the installer can replace the program, and the file's encryption does not detect that. Windows SmartScreen and macOS Gatekeeper warn on an unsigned build. There is no update server and no updater artifact. `createUpdaterArtifacts` is false.

The NSIS package installs for the current user and embeds the WebView2 offline installer, so the installed app does not download a runtime. The uninstaller does not delete `.hushbox` files or the app data folder. No package writes a startup entry.

## Release build

The workspace release profile turns overflow checks on, strips symbols, and sets `panic = "abort"`. Debug assertions are off, so the cheap Argon2 parameters used by tests are rejected. Abort skips destructors: a panic does not run `zeroize` on the way out, and the process ends instead of unwinding. Panic text in this repository is a fixed label. It does not include a password, a key, a recovery key, or entry plaintext. On Windows, abort does not stop Windows Error Reporting: when LocalDumps is set under `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps` or the matching HKCU key, WER can write a dump of that process memory, which abort has not wiped. Hushbox does not clear that setting.

## Unsafe code

`vault-core` denies `unsafe_code`. The exception is `vault-core/src/platform.rs`.

On Linux that file calls `libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` and later `prctl(PR_GET_DUMPABLE)`. No pointers are passed. The set call turns off core dumps and refuses `ptrace` from another user. Root can still attach.

On macOS it calls `libc::setrlimit(RLIMIT_CORE, {0, 0})` and `libc::ptrace(PT_DENY_ATTACH, 0, null, 0)`. The `rlimit` is a local value. The `ptrace` address is null. Root can still bypass `PT_DENY_ATTACH`. The same macOS module calls AppKit to register `NSWorkspaceWillSleepNotification` and `com.apple.screenIsLocked`, and to set `NSWindowSharingNone` on a temporary window during `--selftest`.

On Windows, `platform_windows.rs` calls `WTSRegisterSessionNotification`, `RegisterSuspendResumeNotification`, and `SetWindowDisplayAffinity`. The self-test report is written with `GetStdHandle` so a GUI-subsystem process can still print it. Those handles are the process standard handles. The desktop shell has no other `unsafe` block.

## Logging and Debug

The vault library does not log secrets. `hushbox --selftest` prints one line per check. Those lines are check names and states. The self-test passphrase, the entry secret, the attachment, and the TOTP secret are not among them. The Tauri log plugin is not a dependency.

`Debug` on `Entry`, `TotpRecord`, `CustomField`, `CustomFieldView`, `Generated`, `TotpCode`, and `MemoryClipboard` prints `<redacted>` for password, notes, recovery codes, TOTP secrets, generated text, the current code, custom-field values, and clipboard text. `Session` does not implement `Debug`. Key material is a `secrecy` box. `Display` for `CryptoError`, `VaultError`, and `CommandError` names the failure class and does not include a path or a secret. `Debug` of `VaultError::Io` can still show a filesystem path, because it wraps `std::io::Error`.

## Building the shell

Build and package steps are in `README.md`. Ubuntu packages for the shell are `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`, `libdbus-1-dev`, and a C toolchain. `libssl-dev` is not one of them. `cargo tree -i reqwest`, `cargo tree -i hyper`, and `cargo tree -i openssl-sys` are empty on `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, and `x86_64-apple-darwin`. `Cargo.lock` has no openssl, ureq, curl, or attohttpc crate. WebKit may still use the system's TLS library; Hushbox does not link `openssl-sys`.

The release binary is `target/release/hushbox` (`hushbox.exe` on Windows). Devtools are not enabled.

Manual checks after it starts: the machine is offline and the process opens no listening socket; a release build has no devtools window; locking Hushbox clears the clipboard when it still holds the value Hushbox copied. `ss` or Resource Monitor should show no listen port owned by `hushbox`.
