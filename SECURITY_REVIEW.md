# Security review

Review date: 5 December 2026. Scope is the current source of this repository, read against `SECURITY.md`. Nothing in this review was changed in the application.

## Summary

Someone who has the vault file, the plaintext app-data marker, and the compiled binary, and who does not have the master password, the key file, or the recovery key, cannot read entry plaintext from this code. They also cannot make a forged row decrypt, and an interrupted password change or data-key rotation does not leave the live file with no working credential.

All eight areas below check out. There is no finding to fix. A few behaviors look uneven at first glance (a damaged file returns faster than a wrong password, header fields are not inside the authenticator, old backups still open with the old password). Each of those is either already stated in `SECURITY.md` or does not reveal vault contents. They are described under the matching check so they are not mistaken for an omission.

## Methodology

Read, not executed as a running app:

- `vault-core/src/crypto.rs` — Argon2id, XChaCha20-Poly1305, associated data, recovery-key decode, key wrap and unwrap.
- `vault-core/src/vault.rs` — file format, open and create, SQL, backups, password change, data-key rotation, confirmation before commit.
- `vault-core/src/session.rs` — unlock, lock, clipboard, error mapping, entry JSON.
- `vault-core/src/commands.rs` and `vault-core/src/model.rs` — command surface, validation, `Debug` redaction.
- `vault-core/src/totp.rs` and `totp-rs` 6.0.0 URL and token formatting (the `steam` feature is not enabled).
- `chacha20poly1305` 0.11.0 `ZeroizeOnDrop` for the cipher.
- `vault-app/src-tauri/src/main.rs`, `vault-app/src-tauri/capabilities/main.json`, `vault-app/src-tauri/Cargo.toml` (`tauri` features), and the Svelte sources for HTML insertion, logging, and path handling.
- `SECURITY.md` sections on wrapping, backups, memory, the webview, and `Debug`.

Searched the Rust library and the Svelte app for `println!`, `eprintln!`, `dbg!`, `log::`, `tracing::`, `console.`, `{@html`, `innerHTML`, `document.write`, and `std::process::Command`. The only print in the library is the self-test report writer, which prints check names and states.

Command run:

```text
cargo test -p vault-core --offline --lib -- \
  commands::tests::unlock_failures_are_identical_and_summaries_have_no_secrets \
  vault::tests::tamper_and_swap_fail_and_future_versions_are_refused \
  crypto::tests::tampered_ciphertext_nonce_and_swapped_rows_fail \
  -- --test-threads=1
```

Result: 3 passed, 0 failed, finished in 0.02s. Those tests use the small Argon2 parameters. They check error text and authentication, not wall-clock time.

## Findings

No issue found that meets the threat model.

## Checked—No Issue Found

### 1. Secret handling

No cryptographic key, nonce, password, or entry secret is written to a log, a `println!`, or an error `Display`. `CryptoError`, `VaultError`, and `CommandError` messages are fixed sentences. `Debug` for `Entry`, `TotpRecord`, and `CustomField` prints `<redacted>` for password, notes, recovery codes, the TOTP secret, and custom-field values (`vault-core/src/model.rs`). `Sealed`'s `Debug` prints lengths, not nonce or ciphertext bytes.

`write_entry` zeroizes the JSON buffer after `put_entry` returns, including when `put_entry` fails (`vault-core/src/session.rs`, `write_entry`). `unwrap_key` returns `Authentication` when the opened plaintext is not 32 bytes, and the `SecretSlice` from `decrypt` is dropped on that path. `decode_recovery_key` keeps the decoded bytes in `Zeroizing` buffers; a bad checksum drops them. `XChaCha20Poly1305` implements `ZeroizeOnDrop` in `chacha20poly1305` 0.11.0, and this crate enables that crate's `zeroize` feature. `xchacha` also wipes the temporary key bytes it copied into the cipher key.

The master password arrives at the Tauri command as a `String`, and a key file is read into a `Vec<u8>`. Neither type wipes itself on drop. That is the same on success and on failure, and it matches `SECURITY.md`: decrypted entries live in ordinary strings, and `secrecy` covers the keys. A person who only has the file and the binary never sees those buffers.

### 2. Authenticated encryption

Each `encrypt` call draws a fresh 24-byte nonce from `SysRng`. Associated data is not empty and is not shared across types:

- master wrap: `vault.wrap.master.v1\0` plus the format version
- recovery wrap: `vault.wrap.recovery.v1\0` plus the format version
- entry: `vault.entry.v1\0` plus the format version plus the 16-byte row id
- blob: `vault.blob.v1\0` plus the format version plus the 16-byte blob id

(`vault-core/src/crypto.rs`, `AAD_MASTER` through `AAD_BLOB`.) The unit test `tampered_ciphertext_nonce_and_swapped_rows_fail` rejects a flipped ciphertext byte, a flipped nonce, and a row moved under another id. The same data key under two domains does not decrypt across them.

The header's KDF parameters, salt, and `key_file_required` flag are stored in the clear and are not part of the wrap's associated data. `SECURITY.md` already says the header stores those values and only records that a key file is required. Changing them makes password unwrap fail. It does not make the wrap decrypt under a different password. The recovery wrap does not use the key file or the password KDF, which is the documented recovery behavior.

### 3. Vault file parsing

A file that is not a database, a header row with the wrong shape, a nonce that is not 24 bytes, a wrap shorter than the tag, a `format_version` other than 1, or KDF parameters outside the allowed range returns `VaultError::Database`, `Corrupt`, `Crypto`, or `UnsupportedVersion`. Those are mapped to a `CommandError`. The open path does not `unwrap` or `expect` on file bytes. The `expect` on a 16-byte slice in id generation is a slice of a 32-byte key the process just created, not a field from the file.

KDF parameters read from the header are rejected outside  the development floor in tests and outside 128 MiB / 3 iterations in a release build, and they are also capped at 1 GiB, 32 iterations, and 16 lanes. A value inside that cap is accepted and then used for Argon2. That can make one unlock allocate a large buffer. It does not loop, and it does not return plaintext. Entry and blob ciphertext is decrypted only after the header unwrap has succeeded, so a person without a credential does not reach those rows.

`totp_from_otpauth` uses `Totp::from_url_unchecked`, which returns `Result`. A bad `otpauth` URL becomes `TotpParseError`. Digits are limited to 6–8 and the period to 15–120 before a code is generated. The `steam` panic in `totp-rs` is behind a feature this crate does not enable. SHA-1/256/512 formatting rejects only a digit count above 9, which this code never passes.

The tests `tamper_and_swap_fail_and_future_versions_are_refused` and `tampered_ciphertext_nonce_and_swapped_rows_fail` passed.

### 4. Timing and error text

`map_open_error` (`vault-core/src/session.rs`) sends `Crypto`, `Corrupt`, and `Database` to the same `UnlockFailed` text: "could not open this Hushbox". A wrong password, a wrong key file of an accepted length, and a tampered wrap all reach that text only after Argon2id and a failed authenticator check. `unlock_failures_are_identical_and_summaries_have_no_secrets` passed and checks that those cases produce the same message.

A file that fails earlier does return sooner, and one case uses a different sentence:

- not a database, a header that cannot be parsed, a missing key file, or a key file of the wrong size fails before Argon2, still as `UnlockFailed`
- `format_version` other than 1 is `CommandError::Version` ("this file uses a format this version of Hushbox cannot open") and also skips Argon2

The key-file flag and the format version are already readable in the header without any of this. The faster paths do not return plaintext and do not say whether a password or a key file was wrong. For a header that parses and a key file of the accepted size, wrong password, wrong key file, and a tampered wrap are not distinguishable by the message, and they all pay the KDF. Wall-clock measurement of that claim is listed under Out of Scope.

### 5. Memory lifecycle

`lock_now` sets `vault` to `None`, which drops `Vault` and the `SecretBox` data key, and clears the clipboard only when the current clipboard text still equals the value this session copied. Unlock calls `lock_now` before `Vault::open`, so a failed unlock does not keep a previous session. `Vault::open` stores the data key only in `finish_open`, after both wraps have been checked. If unwrap fails, the `Opening` value is dropped and no data key is saved. The derived key-encryption key is a `SecretKey` and is dropped on that path.

Closing the window runs `session.lock_vault()` on `RunEvent::Exit` (`vault-app/src-tauri/src/main.rs`). Dropping `Session` clears the clipboard secret if it is still ours; dropping the session also drops `Option<Vault>`.

Decrypted entry fields, after a successful unlock, are ordinary `String`s. `SECURITY.md` states that, and states that `mlock` is not used and that `panic = "abort"` skips destructors. Those are not new gaps.

### 6. Input sanitization

SQL statements pass row ids and ciphertext through `params!`. Entry names, usernames, and notes are bytes inside the encrypted JSON, not SQL text.

The webview does not choose vault, key-file, import, or export paths. Those come from the Rust dialogs. `choose_new_vault` and `read_key_file` use that path only as a filesystem path the dialog returned. Attachment import stores `Path::file_name` (the last component) as a display name. Export writes to the dialog path, not to that name. Backup names are built from the vault file's own name plus a fixed suffix (`sibling` in `vault-core/src/vault.rs`).

There is no shell invocation. `std::process::exit` in the self-test path is the process ending, not a command built from user text. Svelte templates interpolate entry names, filenames, and notes as text. There is no `{@html}`, `innerHTML`, or `document.write`. `validate` rejects an empty name and caps notes at 100_000 bytes, passwords at 1024 bytes, and attachment counts. A pasted `otpauth` URL is parsed and stored as TOTP fields; it is not opened as a path or fetched.

The plaintext file in the app data directory is `eula-accepted`, and it stores the license revision string. Lock timing is memory only. Neither file stores a vault path, a key-file path, or a secret.

### 7. Atomicity of backup, password change, and rotation

`mutate` copies the current file into the rolling backup before it starts the SQLite transaction. `change_password` rewraps the same data key inside that transaction. If the process stops before commit, SQLite rolls the live file back. The password that worked before the call still works. `.bak.1` is that same previous state.

`install_rotated_data_key` takes the same kind of snapshot, then in one transaction re-encrypts every row and both wraps, reads them back, and checks that they decrypt (`confirm_rotation`) before `commit`. A failed check rolls back. After a successful commit the live file needs the new wraps. Replacing the recovery key, rotating the data key, and changing the password while rotating all generate the new recovery key and show it first. The snapshot or wrap write starts only after the last group is confirmed. Locking before that confirmation drops the new key, and the previous password and recovery key still open the file.

`SECURITY.md` states that backups taken before a password change or a rotation still open with the old password and the old recovery key. That is what the snapshot-before-commit order does. It is not a leftover wrap in the live file. A crash in the middle of renaming `.bak.N` can drop the oldest backup generation. The live file is not part of those renames.

`export_encrypted` writes a new file. An interrupted export can leave that new file partial. The open vault is not modified.

### 8. Tauri capability scope

`vault-app/src-tauri/capabilities/main.json` grants `core:event:default` and one `allow-*` entry per command the UI calls, including the four license commands. It does not grant dialog, clipboard, filesystem, shell, http, or opener permissions. The process registers only `tauri_plugin_dialog`. `tauri` is depended on with `features = []`, so the devtools feature is not turned on. Commands that read secrets go through `ensure_unlocked` and return the same locked error when the session is locked. `security_status`, `eula_accepted`, `accept_eula`, `license_text`, and `third_party_notices` are intentionally available while locked and do not read the vault.

## Out of Scope

These need a run, a debugger, or another operating system. They were not done for this review.

- Fuzzing the SQLite header and row parser for panics or hangs on pathological files. Tool: `cargo fuzz` with libFuzzer, a target that calls `Vault::open` on the fuzzer's bytes with a fixed wrong password and a 32-byte dummy key file. Corpus: truncated files, bit flips, and oversized `wrapped_data_key` blobs.
- Confirming that freed pages no longer contain key bytes after lock, failed unlock, and process exit. Tool: a debugger or `valgrind --tool=memcheck` with a small harness that unlocks, locks, and then scans; on Windows, VMMap or a LocalDumps capture. `SECURITY.md` already says abort skips `zeroize` and that hibernation can write RAM to disk.
- Measuring whether a wrong password, a wrong key file, and a tampered wrap take the same time. Tool: `hyperfine` or a Criterion bench around `Vault::open` with production Argon2 parameters, same machine, the three inputs above. The message check is already a unit test; the clock is not.
- Network capture of a packaged binary. Tool: the existing install script's `strace -f -e trace=network` and a listen-socket sample, or Wireshark on the host while `hushbox --selftest` runs. This review did not launch the GUI or an installer.
- Windows session-lock and macOS screen-lock delivery. Tool: `Win+L` on Windows and the lock screen on macOS against a build produced on those systems. The listeners were not compiled on this Linux host.
