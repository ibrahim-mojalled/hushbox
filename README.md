# Vault

Vault is a single-user offline password and notes manager for Windows 10/11 and Ubuntu 22.04 or newer. The vault file stays on this computer. There is no account and no network client.

| | |
| --- | --- |
| Product name | Vault |
| Window title | Vault |
| Executable | `vault` |
| Identifier | `com.hushbox.vault` |
| Vault file | `.vault` |

The window title, the product name, and the suggested save name all say Vault. Open and save dialogs for a vault offer the `.vault` extension. Key files and attachments do not use that extension.

## Prerequisites

Rust 1.99.1, pinned in `rust-toolchain.toml`. The shell crate requires 1.92 or newer because of Tauri. Node.js 22 or newer.

Ubuntu also needs `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`, `libdbus-1-dev`, and a C toolchain. Vault does not need `libssl-dev`: `openssl-sys` is not in the crate graph. Windows needs the Visual Studio C++ build tools and the WebView2 runtime.

## Build

From the repository root:

```bash
npm ci --prefix vault-app
cargo run -p vault-app
```

`cargo run` starts the dev shell and the Vite server. A release binary, with devtools still disabled:

```bash
npm run build --prefix vault-app
cargo build -p vault-app --release
```

The binary is `target/release/vault`, or `target\release\vault.exe` on Windows.

## Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny --manifest-path vault-core/Cargo.toml --config vault-core/deny.toml check
cargo deny --manifest-path vault-app/src-tauri/Cargo.toml --config vault-app/src-tauri/deny.toml check
cargo audit
npm test --prefix vault-app
npm audit --prefix vault-app
```

The frontend tests use Vitest, pinned in `vault-app/package-lock.json`. They mock Tauri `invoke`. A lock clears the interface, a shown secret is masked again after 15 seconds, and the page does not write `localStorage`, `sessionStorage`, or IndexedDB.

One Argon2 check uses the production memory cost and is ignored by a normal test run:

```bash
cargo test -p vault-core -- --ignored production_kdf_round_trip
```

It uses 128 MiB and takes about a second.

## Package

Install the Tauri CLI at the same 2.13 release as the `tauri` crate. `--locked` uses the lockfile published with that CLI version. The CLI is not a dependency of Vault and is not in this repo's `Cargo.lock`.

```bash
cargo install tauri-cli --version 2.13.0 --locked
cargo tauri build --manifest-path vault-app/src-tauri/Cargo.toml
```

That builds the release binary and the installers selected in `vault-app/src-tauri/tauri.conf.json`:

- Debian package, `.deb`
- AppImage
- NSIS installer
- MSI installer

Linux bundles land in `target/release/bundle/deb` and `target/release/bundle/appimage`. Windows bundles land in `target\release\bundle\nsis` and `target\release\bundle\msi`.

These installers are not signed. See `SECURITY.md`.

## Upgrade and backup

Format version is 1. This build opens that version and refuses a different one. Installing a new build does not rewrite the vault file.

Before you replace the program, copy the `.vault` file. If the vault uses a key file, copy that file too, and keep the written-down recovery key. The program does not store the key-file path or the recovery key.

Edits keep rolling copies beside the vault: `name.vault.bak.1` through `name.vault.bak.N`. The first open of a UTC day also writes `name.vault.daily.YYYY-MM-DD`. Seven dated copies are kept. Later edits do not replace that day's snapshot.

To restore, quit Vault and replace the `.vault` file with one of those copies, then open it. The copy unlocks with the master password and recovery key from the time it was written. Changing the password, or replacing the recovery key, leaves older copies on the old secret. Rotating the data key does too. Those older copies still contain the same entries. Delete them only after you have opened the current file with the new password or the new recovery key and checked an entry.

Replacing the whole file with an older copy is not detected. Per-row authentication stops a swapped row. It does not stop a whole-file rollback.
