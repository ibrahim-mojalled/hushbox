#!/bin/bash
# Attach the dmg just built, copy Hushbox.app, run --selftest, and delete the app.
# The vault file and the app-data marker must still be there.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

bundle_roots=()
[[ -d target ]] && bundle_roots+=(target)
[[ -d vault-app/src-tauri/target ]] && bundle_roots+=(vault-app/src-tauri/target)
dmg=$(find "${bundle_roots[@]}" -type f -path '*/bundle/dmg/*.dmg' | head -n 1)
if [[ -z ${dmg:-} ]]; then
  echo "dmg was not built"
  exit 1
fi

mount=$(mktemp -d /tmp/hushbox-dmg.XXXXXX)
hdiutil attach "$dmg" -nobrowse -mountpoint "$mount"
app=$(find "$mount" -name 'Hushbox.app' -maxdepth 3 | head -n 1)
if [[ -z ${app:-} ]]; then
  hdiutil detach "$mount" || true
  echo "Hushbox.app was not in the dmg"
  exit 1
fi
rm -rf "$RUNNER_TEMP/Hushbox.app"
cp -R "$app" "$RUNNER_TEMP/Hushbox.app"
hdiutil detach "$mount"
rmdir "$mount" || true

installed=$RUNNER_TEMP/Hushbox.app
bin=$installed/Contents/MacOS/hushbox
echo "codesign:"
codesign -dv --verbose=4 "$installed" || true
echo "spctl:"
spctl --assess --verbose=4 "$installed" || true

agents_before=$(find "$HOME/Library/LaunchAgents" /Library/LaunchAgents -type f 2>/dev/null | sort || true)
marker="$HOME/Library/Application Support/com.hushbox.vault"
mkdir -p "$marker"
echo keep > "$marker/ci-marker"

"$bin" --selftest >"$RUNNER_TEMP/hushbox-selftest.txt" &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  if lsof -nP -p "$pid" -iTCP -sTCP:LISTEN 2>/dev/null | grep -q LISTEN; then
    echo "hushbox is listening"
    kill "$pid" || true
    exit 1
  fi
  sleep 0.5
done
set +e
wait "$pid"
code=$?
set -e
if [[ $code -ne 0 ]]; then
  echo "selftest exited $code"
  cat "$RUNNER_TEMP/hushbox-selftest.txt" || true
  exit "$code"
fi
if grep -E 'hushbox-selftest-passphrase|hushbox-selftest-entry-secret|JBSWY3DPEHPK3PXP|hushbox-clipboard-probe' "$RUNNER_TEMP/hushbox-selftest.txt"; then
  echo "selftest printed a secret"
  exit 1
fi
grep -q '^result: ok$' "$RUNNER_TEMP/hushbox-selftest.txt"
cat "$RUNNER_TEMP/hushbox-selftest.txt"

agents_after=$(find "$HOME/Library/LaunchAgents" /Library/LaunchAgents -type f 2>/dev/null | sort || true)
if [[ $agents_before != "$agents_after" ]]; then
  echo "LaunchAgents changed"
  exit 1
fi
if find "$HOME/Library/LaunchAgents" /Library/LaunchAgents -iname '*hushbox*' -o -iname '*Hushbox*' | grep -q .; then
  echo "a LaunchAgent names Hushbox"
  exit 1
fi

upgrade=$(mktemp -d)
cp -R "$installed" "$RUNNER_TEMP/Hushbox-next.app"
"$bin" --selftest write "$upgrade"
rm -rf "$installed"
cp -R "$RUNNER_TEMP/Hushbox-next.app" "$installed"
"$bin" --selftest read "$upgrade"
test -f "$upgrade/selftest.hushbox"

rm -rf "$installed"
test -f "$marker/ci-marker"
test -f "$upgrade/selftest.hushbox"
echo "macos install selftest passed"
