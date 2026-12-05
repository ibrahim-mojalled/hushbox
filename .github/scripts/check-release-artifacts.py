#!/usr/bin/env python3
"""Fail if a release build enables devtools or ships a source map.

The frontend is embedded in the binary, so a .map file inside an installer
archive is not the only place one can hide. This also scans dist, the release
binary, and the installer bytes for a source-map marker, and scans the binary
for the devtools hotkey script that Tauri compiles in only when devtools are on.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MAP_MARKER = b"sourceMappingURL"
DEVTOOLS_MARKER = b"toggleDevtoolsHotkey"
INSTALLER_SUFFIXES = {".deb", ".AppImage", ".msi", ".exe", ".dmg"}


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(1)


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def check_source() -> None:
    cargo = read(ROOT / "Cargo.toml")
    if not re.search(r"(?m)^strip\s*=\s*true\s*$", cargo):
        fail("the release profile does not set strip = true")
    if not re.search(r"(?m)^debug\s*=\s*false\s*$", cargo):
        fail("the release profile does not set debug = false")

    app = read(ROOT / "vault-app" / "src-tauri" / "Cargo.toml")
    for line in app.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "devtools" in line:
            fail(f"devtools is enabled in vault-app/src-tauri/Cargo.toml: {stripped}")

    config = read(ROOT / "vault-app" / "src-tauri" / "tauri.conf.json")
    if re.search(r'"devtools"\s*:\s*true', config):
        fail("tauri.conf.json enables devtools")

    vite = read(ROOT / "vault-app" / "vite.config.ts")
    if "sourcemap: false" not in vite:
        fail("vite.config.ts does not set sourcemap: false")
    if 'minify: "oxc"' not in vite and "minify: 'oxc'" not in vite:
        fail("vite.config.ts does not minify the production bundle")


def walk_files(path: pathlib.Path):
    if path.is_file():
        yield path
        return
    if path.is_dir():
        for child in path.rglob("*"):
            if child.is_file():
                yield child


def check_dist() -> None:
    dist = ROOT / "vault-app" / "dist"
    if not dist.is_dir():
        fail("vault-app/dist is missing, so the frontend bundle was not built")
    maps = [item for item in walk_files(dist) if item.suffix == ".map"]
    if maps:
        fail("frontend dist contains a source map: " + ", ".join(str(item) for item in maps))
    for item in walk_files(dist):
        if MAP_MARKER in item.read_bytes():
            fail(f"frontend dist refers to a source map: {item}")


def binaries() -> list[pathlib.Path]:
    found = []
    target = ROOT / "vault-app" / "src-tauri" / "target"
    cargo_target = pathlib.Path("/tmp")
    roots = [target]
    sandbox = pathlib.Path("/tmp/cursor-sandbox-cache")
    if sandbox.is_dir():
        roots.extend(sandbox.glob("*/cargo-target"))
    for root in roots:
        if not root.is_dir():
            continue
        for name in ("hushbox", "hushbox.exe"):
            found.extend(root.glob(f"release/{name}"))
            found.extend(root.glob(f"*/release/{name}"))
    # The package job may use the default target directory inside src-tauri.
    found.extend((ROOT / "target").glob(f"release/hushbox"))
    found.extend((ROOT / "target").glob("*/release/hushbox"))
    found.extend((ROOT / "target").glob("release/hushbox.exe"))
    unique = []
    seen = set()
    for path in found:
        if path.is_file() and path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def installers() -> list[pathlib.Path]:
    found = []
    for root in binaries_roots():
        bundle = list(root.glob("**/bundle/**/*"))
        found.extend(item for item in bundle if item.is_file() and item.suffix in INSTALLER_SUFFIXES)
    return found


def binaries_roots() -> list[pathlib.Path]:
    roots = [
        ROOT / "vault-app" / "src-tauri" / "target",
        ROOT / "target",
    ]
    sandbox = pathlib.Path("/tmp/cursor-sandbox-cache")
    if sandbox.is_dir():
        roots.extend(path for path in sandbox.glob("*/cargo-target") if path.is_dir())
    return [root for root in roots if root.is_dir()]


def check_no_map_files() -> None:
    for root in binaries_roots():
        for item in root.glob("**/bundle/**/*.map"):
            fail(f"installer output contains a source map: {item}")
        for item in root.glob("release/resources/**/*.map"):
            fail(f"bundled resources contain a source map: {item}")


def check_binary(path: pathlib.Path) -> None:
    data = path.read_bytes()
    if MAP_MARKER in data:
        fail(f"{path} contains a source map reference")
    if DEVTOOLS_MARKER in data:
        fail(f"{path} contains the devtools hotkey, so devtools are enabled")
    file_bin = "file"
    try:
        described = subprocess.check_output([file_bin, str(path)], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return
    if "not stripped" in described:
        fail(f"{path} still has symbols: {described.strip()}")


def check_deb(path: pathlib.Path) -> None:
    try:
        listing = subprocess.check_output(["dpkg-deb", "-c", str(path)], text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        fail(f"could not list {path}: {error}")
    if ".map" in listing:
        fail(f"{path} contains a .map file")
    if "LICENSE.txt" not in listing or "THIRD_PARTY_LICENSES.txt" not in listing:
        fail(f"{path} does not bundle LICENSE.txt and THIRD_PARTY_LICENSES.txt")


def check_notices_present() -> None:
    names = {"LICENSE.txt", "THIRD_PARTY_LICENSES.txt"}
    found = set()
    for root in binaries_roots():
        for pattern in (
            "release/resources/*",
            "*/release/resources/*",
            "**/bundle/**/LICENSE.txt",
            "**/bundle/**/THIRD_PARTY_LICENSES.txt",
        ):
            for item in root.glob(pattern):
                if item.is_file() and item.name in names:
                    found.add(item.name)
    if found != names:
        missing = ", ".join(sorted(names - found))
        fail(f"the built output is missing {missing}")


def main() -> None:
    check_source()
    check_dist()
    built = binaries()
    if not built:
        fail("no release hushbox binary was found")
    for path in built:
        check_binary(path)
    check_no_map_files()
    packaged = installers()
    if not packaged:
        fail("no installer was found")
    for path in packaged:
        data = path.read_bytes()
        if MAP_MARKER in data:
            fail(f"{path} contains a source map reference")
        if DEVTOOLS_MARKER in data:
            fail(f"{path} contains the devtools hotkey")
        if path.suffix == ".deb":
            check_deb(path)
    check_notices_present()
    print(
        f"release artifacts ok: {len(built)} binaries, {len(packaged)} installers, "
        "no source maps, devtools off"
    )


if __name__ == "__main__":
    main()
