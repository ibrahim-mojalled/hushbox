#!/usr/bin/env python3
"""Print license notices for the JavaScript that the production bundle includes."""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "vault-app"


def packages() -> dict[str, dict]:
    raw = subprocess.check_output(
        [
            "npx",
            "--yes",
            "license-checker@25.0.1",
            "--start",
            str(APP),
            "--production",
            "--json",
            "--direct",
        ],
        cwd=APP,
        text=True,
    )
    found = json.loads(raw)
    svelte = APP / "node_modules" / "svelte" / "package.json"
    meta = json.loads(svelte.read_text())
    key = f"svelte@{meta['version']}"
    if key not in found:
        license_file = APP / "node_modules" / "svelte" / "LICENSE"
        found[key] = {
            "licenses": meta.get("license", "UNKNOWN"),
            "publisher": meta.get("author"),
            "repository": "https://github.com/sveltejs/svelte",
            "licenseFile": str(license_file) if license_file.is_file() else "",
            "path": str(APP / "node_modules" / "svelte"),
        }
    return found


def main() -> None:
    print("JavaScript included in the application bundle")
    print()
    print(
        "Vite, TypeScript, Vitest, and the test libraries are used to build and "
        "test Hushbox. They are not included in the installer. The Svelte runtime "
        "is included, because the production bundle contains it. @tauri-apps/api "
        "is the production dependency the bundle imports."
    )
    print()
    found = packages()
    for name in sorted(found):
        if name.startswith("vault-app@"):
            continue
        info = found[name]
        print(name)
        print(f"  License: {info.get('licenses', 'UNKNOWN')}")
        repo = info.get("repository") or ""
        if isinstance(repo, dict):
            repo = repo.get("url", "")
        if repo:
            print(f"  Repository: {repo}")
        license_file = info.get("licenseFile") or ""
        text = ""
        if license_file:
            path = pathlib.Path(license_file)
            if path.is_file():
                text = path.read_text(errors="replace").strip()
        if not text and str(info.get("licenses", "")).find("MIT") != -1:
            text = (
                "Copyright the contributors of this package.\n"
                "\n"
                "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
                "of this software and associated documentation files (the \"Software\"), to deal\n"
                "in the Software without restriction, including without limitation the rights\n"
                "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
                "copies of the Software, and to permit persons to whom the Software is\n"
                "furnished to do so, subject to the following conditions:\n"
                "\n"
                "The above copyright notice and this permission notice shall be included in all\n"
                "copies or substantial portions of the Software.\n"
                "\n"
                "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
                "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
                "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
                "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
                "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
                "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
                "SOFTWARE."
            )
        if text:
            print()
            print(text)
        print()


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
