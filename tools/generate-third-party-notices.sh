#!/bin/bash
# Rebuild THIRD_PARTY_LICENSES.txt from the locked Rust graph and the
# JavaScript that the production bundle includes.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

cargo about generate \
  --config about.toml \
  --manifest-path Cargo.toml \
  --workspace \
  --offline \
  --locked \
  --fail \
  about.hbs > /tmp/hushbox-rust-notices.txt

python3 tools/npm-notices.py > /tmp/hushbox-npm-notices.txt

{
  cat <<'EOF'
Third-party notices for Hushbox

Hushbox's own code is proprietary. LICENSE.txt is the license for that code.
The components below are open source and keep their own licenses. Those
licenses do not relicense Hushbox's own code.

MIT, Apache-2.0, BSD, ISC, BSL-1.0, Zlib, Unicode, CC0, and
Apache-2.0 WITH LLVM-exception allow a proprietary application when these
notices stay with the program.

MPL-2.0 is different and only applies to the files under that license.
Those files stay under MPL-2.0. Hushbox's own files are not under MPL-2.0.
The source for an MPL-2.0 component is the crate name and version listed
under that license, as published to crates.io.

EOF
  echo "Rust crates linked into the application"
  echo
  cat /tmp/hushbox-rust-notices.txt
  echo
  cat /tmp/hushbox-npm-notices.txt
} > THIRD_PARTY_LICENSES.txt

if grep -E '^(GPL-|AGPL-|LGPL-)' THIRD_PARTY_LICENSES.txt >/dev/null; then
  echo "a copyleft license that this proprietary build does not accept was listed" >&2
  exit 1
fi
echo "wrote THIRD_PARTY_LICENSES.txt"
