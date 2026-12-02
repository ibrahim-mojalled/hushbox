# Vault security

Vault is a single-user desktop app. There is no server, account, or network client. The threat model is someone who can read or replace the vault file, and someone who can run code on the machine while the vault is unlocked.

## What the file protects

A random 256-bit data key encrypts every entry and every attachment with XChaCha20-Poly1305. A unique 24-byte nonce is stored with each ciphertext. Associated data binds the ciphertext to its row id and the format version, so a copied row does not decrypt under a different id.

The data key is wrapped twice:

- A key-encryption key from the master password, via Argon2id. The header stores the salt and the memory, iteration, and lane counts. A release build refuses parameters below 128 MiB and 3 iterations. A wrong password fails the same way a tampered wrap fails: the authenticator does not match.
- A random 256-bit recovery key, used directly as a wrapping key. It is shown once, as grouped Base32 plus an 8-character checksum. It is not written to the vault.

## Key file

A vault can require a key file. The file is 32 random bytes written to a path the user chooses. That path is not stored. Before Argon2 runs, the file is reduced to 32 bytes:

`SHA-256("vault.keyfile.v1\0" || length as 8 little-endian bytes || file bytes)`

Files larger than 1 MiB are refused. The length is a fixed-width integer so two different files cannot be arranged into the same hash input.

That digest is the Argon2 secret. The header only records that a key file is required.

The recovery key does not use the key file. Anyone who has the recovery key can open the vault without the key file and without the master password.

## Password changes and old backups

Changing the master password, or replacing the recovery key, can re-wrap the same data key. The rows stay as they are. Every backup made before that change still opens with the old password or the old recovery key, and it still contains the same secrets.

The alternative is to rotate the data key. Rotation takes a snapshot first, then in one SQLite transaction re-encrypts every entry and attachment under a new data key and replaces both wraps. Before that transaction commits, Vault reads the new rows and both wraps back and checks that they decrypt. If the check fails, the transaction rolls back and the file is unchanged. The current file then needs the new password or the new recovery key. Backups taken before the rotation are unchanged: they still open with the old password and the old recovery key, because they still hold the old data key. After a rotation, Vault can delete the `.bak.*` and `.daily.*` files from before that rotation. Later snapshots are kept. Each snapshot file contains a random 16-byte stamp. Deletion matches that stamp, so a renamed snapshot is still removed. The match does not use a Unix inode or a Windows file index.

## Daily snapshots and rollback

Edits keep a rolling set of copies beside the vault (`name.bak.1` through `name.bak.N`). The first open of a UTC day also writes `name.daily.YYYY-MM-DD`. Seven of those dated copies are kept. Later edits do not replace the day's snapshot.

None of this is an undo log inside the app. Restoring a backup means replacing the vault file. The format also cannot tell that the whole file was replaced with an older copy. Per-row authentication stops swapped rows. It does not stop whole-file rollback.

## What this does not stop

- Malware, or a person, on the machine while the vault is unlocked can read the decrypted entries.
- Losing both the master password and the recovery key loses the data. There is no third way in.
- Losing the key file is recoverable only with the recovery key. The password alone is not enough when the vault requires a key file.
- The database shows row counts, ciphertext sizes, and `updated_at`. Names, usernames, and file names are inside the ciphertext.
- The lock file is an advisory OS lock. It stops a second Vault process. It does not stop another program from reading the file.
- Keys are zeroized when dropped. They are not locked into RAM. Swap and hibernation can still capture them.
- A clipboard manager may keep its own history. On Linux, secret copies set the `x-kde-passwordManagerHint` exclusion. On Windows, arboard's `SetExtWindows::exclude_from_monitoring` sets `ExcludeClipboardContentFromMonitorProcessing`, which covers clipboard history and cloud clipboard upload. Other platforms have no exclusion flag in this build. Vault still clears the clipboard on lock and on exit when it still holds the value Vault copied.
- Linux calls `prctl(PR_SET_DUMPABLE, 0)`, which disables core dumps and refuses ptrace from another user. Root can still attach. Windows has no equivalent in this process.
- Unix builds flush the parent directory after a new file is renamed into place. Windows cannot open a directory and `sync_all` it through `std::fs::File`. The file itself is flushed, and a crash can still lose the directory entry until Windows writes its metadata.
- Tauri content protection is applied on Windows and blocks ordinary screen capture. It does nothing on Linux.
- Suspend is detected by comparing the wall clock with a monotonic clock. A jump larger than 15 seconds locks the vault. Linux also listens for logind `PrepareForSleep` and session `Lock` when the system bus is available. Windows session lock is not delivered to this process; the inactivity timer still runs.
- Minimize locks the vault only when that option is turned on. It is off by default.
- The webview capability lists Vault's commands and the lock event. It does not list dialog, clipboard, filesystem, shell, http, or opener permissions. Dialogs run in Rust. Copy runs in Rust. The webview cannot supply a vault path, a key-file path, or an attachment path. The `devtools` feature is not enabled.
- `tauri-plugin-dialog` links `tauri-plugin-fs` so the Rust dialog can return a path. The shell does not register the filesystem plugin, and the capability does not grant it, so the page cannot call filesystem commands.
- `vault-app`'s deny policy checks `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` only. On those targets `cargo tree -i reqwest -p vault-app` and `cargo tree -i hyper -p vault-app` are empty, so reqwest, hyper, ureq, curl, and attohttpc stay banned. Tauri pulls reqwest only for Android and iOS, which this app does not build. `cargo tree -i tauri-plugin-fs -p vault-app` shows it is reached only through `tauri-plugin-dialog`. Licenses added for that Tauri graph, and not for `vault-core`, are MPL-2.0 (cssparser and dirs, via tauri-utils and wry) and Apache-2.0 WITH LLVM-exception (target-lexicon, via Tauri's cfg-expr).

## Installers

The `.deb`, AppImage, NSIS, and MSI packages are not signed. Nothing in the operating system check proves that the installer you received is the one this source built. A person who can replace the installer can replace the program, and the vault file's encryption does not detect that. Windows SmartScreen and a normal Ubuntu install will warn. Build from this source, or compare the installer against a hash you got from a channel you already trust. There is no update server and no updater artifact.

## Release build

The workspace release profile turns overflow checks on, strips symbols, and sets `panic = "abort"`. Debug assertions are off, so the cheap Argon2 parameters used by tests are rejected. Abort skips destructors: a panic does not run `zeroize` on the way out, and the process ends instead of unwinding. Panic text in this repository is a fixed label. It does not include a password, a key, a recovery key, or entry plaintext.

## Unsafe code

`vault-core` denies `unsafe_code`. The one exception is `vault-core/src/platform.rs`, which allows it for a single Linux call:

`libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)`

No pointers are passed. The call turns off core dumps and refuses `ptrace` from another user. Root can still attach. Other platforms do not make this call. The desktop shell has no `unsafe` block.

## Logging and Debug

There is no `println`, `eprintln`, `dbg`, `log`, `tracing`, or `console` call in the vault code. The Tauri log plugin is not a dependency.

`Debug` on `Entry`, `TotpRecord`, `CustomField`, `CustomFieldView`, `Generated`, `TotpCode`, and `MemoryClipboard` prints `<redacted>` for password, notes, recovery codes, TOTP secrets, generated text, the current code, custom-field values, and clipboard text. `Session` does not implement `Debug`. Key material is a `secrecy` box. `Display` for `CryptoError`, `VaultError`, and `CommandError` names the failure class and does not include a path or a secret. `Debug` of `VaultError::Io` can still show a filesystem path, because it wraps `std::io::Error`.

## Building the shell

Build and package steps are in `README.md`. Ubuntu packages for the shell are `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`, `libdbus-1-dev`, and a C toolchain. `libssl-dev` is not one of them. `cargo tree -i openssl-sys -p vault-app` matches no package on `x86_64-unknown-linux-gnu` or `x86_64-pc-windows-msvc`, and `Cargo.lock` has no openssl crate. WebKit may still use the system's TLS library; Vault does not link `openssl-sys`.

The release binary is `target/release/vault` (`vault.exe` on Windows). Devtools are not enabled.

Manual checks after it starts: the machine is offline and the process opens no listening socket; a release build has no devtools window; locking the vault clears the clipboard when it still holds the value Vault copied. `ss` or Resource Monitor should show no listen port owned by `vault`.
