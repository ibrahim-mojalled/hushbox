# Hushbox

Hushbox is a single-user offline password and notes manager for Windows 10/11, Ubuntu 22.04 or newer, and macOS. The file stays on this computer. There is no account and no network client.

| | |
| --- | --- |
| Product name | Hushbox |
| Window title | Hushbox |
| Executable | `hushbox` |
| Identifier | `com.hushbox.vault` |
| File | `.hushbox` |

The window title, the product name, and the suggested save name all say Hushbox. Open and save dialogs offer the `.hushbox` extension, and the open dialog also lists all files. Hushbox opens the file you choose even when the extension is something else. Key files and attachments do not use `.hushbox`. The bundle identifier stays `com.hushbox.vault`, so the app data folder does not move.

## Prerequisites

Rust 1.99.1, pinned in `rust-toolchain.toml`. The shell crate requires 1.92 or newer because of Tauri. Node.js 22 or newer.

Ubuntu also needs `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`, `libdbus-1-dev`, and a C toolchain. Hushbox does not need `libssl-dev`: `openssl-sys` is not in the crate graph. Windows needs the Visual Studio C++ build tools and the WebView2 runtime.

## Build

From the repository root:

```bash
npm ci --prefix vault-app
npm run build --prefix vault-app
cargo run -p vault-app
```

`cargo run` embeds `vault-app/dist`, including `index.html`. Without that build, the window reports `asset not found: index.html`. A release binary, with devtools still disabled:

```bash
npm run build --prefix vault-app
cargo build -p vault-app --release
```

The binary is `target/release/hushbox`, or `target\release\hushbox.exe` on Windows. After a Linux package install, the desktop entry is named Hushbox and starts `hushbox`.

`hushbox --selftest` creates a throwaway file in a new temp directory, exercises it with the production Argon2 parameters, prints a plain-text report, and deletes that directory. It refuses a directory inside the `com.hushbox.vault` app-data or config folders. `hushbox --selftest write <dir>` leaves `selftest.hushbox` and `selftest.key` in `<dir>`. `hushbox --selftest read <dir>` opens that file. The passphrase is a fixed test value compiled into the binary. The report does not print it. The command exits non-zero when a check fails.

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

## Install a release

A version tag `v*` builds a draft GitHub release. The assets are a `.deb`, an AppImage, an NSIS setup, an MSI, a universal macOS `.dmg` (arm64 and x86_64), and `SHA256SUMS`. The app does not download updates. Installing a newer build over an older one does not rewrite the `.hushbox` file.

The Windows installers are per-user and embed the WebView2 offline runtime, so setup does not download WebView2. They do not add a startup entry. Uninstall does not delete a `.hushbox` file or the `com.hushbox.vault` app data folder.

### Check the download

Put `SHA256SUMS` in the same directory as the installer you downloaded.

Linux:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

macOS:

```bash
grep -F "$(basename -- "$INSTALLER")" SHA256SUMS | shasum -a 256 -c
```

Windows PowerShell, after you replace the name:

```powershell
(Get-FileHash .\Hushbox_0.1.1_x64-setup.exe -Algorithm SHA256).Hash
```

Compare that hex value with the matching line in `SHA256SUMS`.

The release workflow also writes a GitHub build-provenance attestation for each installer and for `SHA256SUMS`. That attestation says the file was produced by this repository's release workflow. It is not a code signature.

```bash
gh attestation verify Hushbox_0.1.1_amd64.deb --repo OWNER/REPO
gh attestation verify SHA256SUMS --repo OWNER/REPO
```

Replace `OWNER/REPO` with the GitHub repository that published the draft, and replace the installer name with the file you downloaded.

### Ubuntu and Debian

```bash
sudo apt install ./Hushbox_0.1.1_amd64.deb
```

The `./` is required. Without it, apt looks up a package name instead of the file. The first install of an unsigned package can ask you to confirm. The package command and the desktop entry both start `hushbox`. The desktop file is `Hushbox.desktop`. The macOS application is `Hushbox.app`. Windows installs `hushbox.exe`.

To run the AppImage instead:

```bash
sudo apt install libfuse2
chmod +x Hushbox_0.1.1_amd64.AppImage
./Hushbox_0.1.1_amd64.AppImage
```

On Ubuntu 24.04 and newer, if `libfuse2` is not found, install `libfuse2t64`.

### Windows

Run `Hushbox_0.1.1_x64-setup.exe`. The MSI is optional: `Hushbox_0.1.1_x64_en-US.msi`.

SmartScreen says "Windows protected your PC" for an unsigned setup. Choose More info, then Run anyway.

### macOS

Open the `.dmg` and copy `Hushbox.app` to Applications.

Gatekeeper says Apple cannot check the app for malicious software. Right-click `Hushbox.app`, choose Open, then Open. If that dialog was already dismissed: System Settings, Privacy & Security, Open Anyway. From a terminal:

```bash
xattr -dr com.apple.quarantine /Applications/Hushbox.app
```

### Upgrade

Install the new package the same way. Do not uninstall first.

- `.deb`: `sudo apt install ./` the new file. apt replaces the package.
- AppImage: replace the old AppImage file.
- NSIS or MSI: run the new installer. It installs over the current per-user copy.
- macOS: copy the new `Hushbox.app` onto the existing one and choose Replace.

Copy the `.hushbox` file before you replace the program. If it uses a key file, copy that too. The program does not store the key-file path.

### Signing, when you want it

The workflow does not sign unless these repository secrets are set. Empty secrets are not passed to the build.

macOS, both required together: `APPLE_CERTIFICATE` (base64 of the `.p12`) and `APPLE_CERTIFICATE_PASSWORD`. `APPLE_SIGNING_IDENTITY` is optional and must match the certificate when you set it. Notarization runs only when `APPLE_ID`, `APPLE_PASSWORD`, and `APPLE_TEAM_ID` are all set.

Windows, both required together: `WINDOWS_CERTIFICATE` (base64 of the `.pfx`) and `WINDOWS_CERTIFICATE_PASSWORD`. The workflow imports the certificate and passes its thumbprint to the bundler, with a timestamp from `http://timestamp.digicert.com`. That timestamp request happens on the build machine, not in the app.

Do not set an updater key. `createUpdaterArtifacts` stays false, and the workflow does not upload `latest.json`.

## Package

Install the Tauri CLI at the same 2.13 release as the `tauri` crate. `--locked` uses the lockfile published with that CLI version. The CLI is not a dependency of Hushbox and is not in this repo's `Cargo.lock`.

```bash
cargo install tauri-cli --version 2.13.0 --locked
```

On each operating system, run this from `vault-app/src-tauri` and pass only the bundles that host can build:

```bash
cargo tauri build --bundles deb,appimage
cargo tauri build --bundles nsis,msi
cargo tauri build --target universal-apple-darwin --bundles dmg
```

The universal macOS command needs both `aarch64-apple-darwin` and `x86_64-apple-darwin` installed with rustup. Linux bundles land in `target/release/bundle/deb` and `target/release/bundle/appimage`. Windows bundles land in `target\release\bundle\nsis` and `target\release\bundle\msi`. The `.dmg` lands under `target/universal-apple-darwin/release/bundle/dmg`.

`tauri.conf.json` selects `.deb`, AppImage, per-user NSIS, MSI, and `.dmg`. NSIS uses the WebView2 offline installer. `windows/hooks.nsh` keeps the uninstaller from deleting the app data folder.

Record the SHA-256 of an installer you built yourself:

```bash
sha256sum target/release/bundle/deb/*.deb target/release/bundle/appimage/*.AppImage
```

On Windows:

```powershell
Get-FileHash target\release\bundle\nsis\*.exe, target\release\bundle\msi\*.msi
```

On macOS:

```bash
shasum -a 256 target/universal-apple-darwin/release/bundle/dmg/*.dmg
```

These installers are unsigned unless you set the secrets above. See `SECURITY.md`.

CI builds those installers on `ubuntu-latest`, `ubuntu-22.04`, `windows-latest`, `windows-2022`, `macos-latest` (arm64), and `macos-15-intel`. Each job installs the package it built and runs `--selftest` on that binary. The upgrade step installs that same build, runs `--selftest write`, installs it again, and runs `--selftest read`. That checks that replacing the program leaves the file in place. It is not a comparison of two different commits. A release tag also downloads the draft assets, checks `SHA256SUMS`, and runs `gh attestation verify`.

## Still tested by hand

This workspace has not run the Windows or macOS installers, and it has not run the packaged Linux install. These still need a person and a real machine:

- Windows: the NSIS and MSI windows, SmartScreen, WebView2 starting, `Win+L` actually locking an open vault, and a real suspend. CI only checks that the subscription calls succeed and that no Run key or scheduled task appears.
- macOS: Gatekeeper on a physical Mac, `codesign` and `spctl` beyond the log line CI prints, the lock screen actually locking an open vault, and closing the lid. CI records `codesign -dv` and `spctl` and does not fail the job when the build is unsigned.
- Clipboard history UI on Windows, macOS, X11, and Wayland. `--selftest` checks that the exclusion call succeeds and that a clear removes the test value. It does not open the history panel.
- A debugger that is already attached, and root attaching after `PT_DENY_ATTACH` or `PR_SET_DUMPABLE`.
- Wayland on a compositor other than headless `sway`. A compositor without the data-control protocol cannot take the clipboard call. X11 does not use that protocol. On this machine, under Xvfb with `WAYLAND_DISPLAY` unset, the X11 exclusion call succeeded and clear removed the marker. Wayland was not run here. A manager that ignores the hint can keep its own copy.
- Hibernation, and another program reading the `.hushbox` file while it is open. The lock file does not stop that read.

## Upgrade and backup

Format version is 1. This build opens that version and refuses a different one. Installing a new build over the old one does not rewrite the `.hushbox` file. Use the install steps above. Uninstalling is not part of an upgrade.

Before you replace the program, copy the `.hushbox` file. If it uses a key file, copy that file too, and keep the written-down recovery key. The program does not store the key-file path or the recovery key.

Backups are on by default. Settings can turn them off, choose a folder, and set how many copies to keep. Copies are written only while Hushbox is open. If that folder is missing, Hushbox still saves and asks you to pick the folder again.

Edits keep rolling copies: `name.hushbox.bak.1` through `name.hushbox.bak.N`, beside the file unless a folder was chosen. The first open of a UTC day also writes `name.hushbox.daily.YYYY-MM-DD`. The lock file stays beside the vault: `name.hushbox.lock`. Five rolling copies and seven dated copies are the defaults. Later edits do not replace that day's snapshot. Turning a kind of copy off deletes the copies of that kind already in the folder. Turning backups off leaves them.

To restore, quit Hushbox and replace the `.hushbox` file with one of those copies, then open it. The copy unlocks with the master password and recovery key from the time it was written. Changing the password, or replacing the recovery key, leaves older copies on the old secret. Rotating the data key does too. Those older copies still contain the same entries. Delete them only after you have opened the current file with the new password or the new recovery key and checked an entry.

Replacing the whole file with an older copy is not detected. Per-row authentication stops a swapped row. It does not stop a whole-file rollback.

After a data key rotation, prune older copies that have already left the machine, including other disks and synced history. Those copies still open with the old password and the old recovery key. The in-app delete only removes local `.bak.*` and `.daily.*` files from before that rotation.

## Syncthing

If the folder that holds the file is synced, put this `.stignore` in that folder:

```
*.lock
*.bak.*
```

The `.lock` file only marks the process that has the file open. The `.bak.*` copies change on every edit. The `.hushbox` file and the `.daily.*` snapshots are the copies worth syncing. A file named `secrets.hushbox` keeps backups at `secrets.hushbox.bak.1` and `secrets.hushbox.daily.YYYY-MM-DD`, and the lock at `secrets.hushbox.lock`. If Settings points the copies at another folder, they are written there instead.

## Disk encryption

Use BitLocker on Windows, or LUKS on Ubuntu, and encrypt swap on both. Hushbox does not lock secrets into RAM, so swap and hibernation can still hold them. See `SECURITY.md`.
