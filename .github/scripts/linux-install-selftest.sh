#!/bin/bash
# Install the .deb and AppImage just built, run hushbox --selftest, and
# uninstall. Vault files and the app-data marker must still be there.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

bundle_roots=()
[[ -d target ]] && bundle_roots+=(target)
[[ -d vault-app/src-tauri/target ]] && bundle_roots+=(vault-app/src-tauri/target)
mapfile -t debs < <(find "${bundle_roots[@]}" -type f -path '*/bundle/deb/*.deb' | sort)
mapfile -t images < <(find "${bundle_roots[@]}" -type f -path '*/bundle/appimage/*.AppImage' | sort)
if ((${#debs[@]} == 0 || ${#images[@]} == 0)); then
  echo "deb and AppImage were not both built"
  exit 1
fi
deb=${debs[0]}
image=${images[0]}
chmod +x "$image"

marker_dir=${XDG_DATA_HOME:-$HOME/.local/share}/com.hushbox.vault
mkdir -p "$marker_dir" "$HOME/.config/autostart"
echo keep > "$marker_dir/ci-marker"
before_auto=$(find "$HOME/.config/autostart" -type f | sort | sha256sum)
before_units=$(find "$HOME/.config/systemd" /etc/systemd/system -iname '*hushbox*' -o -iname '*Hushbox*' 2>/dev/null | sort || true)

sudo apt-get install -y "./$deb"
command -v hushbox >/dev/null
desktop=/usr/share/applications/Hushbox.desktop
test -f "$desktop"
if grep -q 'X-GNOME-Autostart-enabled=true' "$desktop"; then
  echo "desktop entry enables autostart"
  exit 1
fi
after_auto=$(find "$HOME/.config/autostart" -type f | sort | sha256sum)
if [[ $before_auto != "$after_auto" ]]; then
  echo "autostart directory changed"
  exit 1
fi
after_units=$(find "$HOME/.config/systemd" /etc/systemd/system -iname '*hushbox*' -o -iname '*Hushbox*' 2>/dev/null | sort || true)
if [[ $before_units != "$after_units" ]]; then
  echo "a systemd unit was added"
  exit 1
fi

export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/tmp/hushbox-runtime}
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
Xvfb :98 -screen 0 1280x720x24 >/tmp/hushbox-xvfb.log 2>&1 &
xvfb_pid=$!
trap 'kill $xvfb_pid >/dev/null 2>&1 || true' EXIT
ready=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if [[ -S /tmp/.X11-unix/X98 ]]; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ $ready -ne 1 ]]; then
  echo "Xvfb did not start"
  cat /tmp/hushbox-xvfb.log || true
  exit 1
fi
export DISPLAY=:98
unset WAYLAND_DISPLAY || true

run_report() {
  local out=$1
  shift
  "$@" >"$out"
  if grep -E 'hushbox-selftest-passphrase|hushbox-selftest-entry-secret|hushbox-selftest-attachment|JBSWY3DPEHPK3PXP|hushbox-clipboard-probe' "$out"; then
    echo "selftest printed a secret"
    exit 1
  fi
  grep -q '^result: ok$' "$out"
}

run_report /tmp/hushbox-selftest.txt hushbox --selftest
grep -q '^clipboard_backend: x11$' /tmp/hushbox-selftest.txt
grep -q '^clipboard_exclusion: call succeeded$' /tmp/hushbox-selftest.txt
grep -q '^core_dumps: disabled$' /tmp/hushbox-selftest.txt
grep -q '^system_bus: present$' /tmp/hushbox-selftest.txt
cat /tmp/hushbox-selftest.txt

DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/hushbox-no-system-bus \
  run_report /tmp/hushbox-no-bus.txt hushbox --selftest
grep -q '^system_bus: absent$' /tmp/hushbox-no-bus.txt
grep -q '^screen_lock: clock-jump fallback$' /tmp/hushbox-no-bus.txt
grep -q '^sleep: clock-jump fallback$' /tmp/hushbox-no-bus.txt
echo "no system bus:"
cat /tmp/hushbox-no-bus.txt

sudo --preserve-env=DISPLAY,XAUTHORITY,HOME,USER,XDG_RUNTIME_DIR \
  env WAYLAND_DISPLAY= unshare -n hushbox --selftest >/tmp/hushbox-unshare.txt
grep -q '^result: ok$' /tmp/hushbox-unshare.txt

sudo --preserve-env=DISPLAY,XAUTHORITY,HOME,USER,XDG_RUNTIME_DIR \
  env WAYLAND_DISPLAY= strace -f -o /tmp/hushbox.strace hushbox --selftest >/tmp/hushbox-strace-out.txt
sudo chmod a+r /tmp/hushbox.strace
python3 - <<'PY'
from pathlib import Path
bad = []
for line in Path("/tmp/hushbox.strace").read_text(errors="replace").splitlines():
    if "connect" not in line and "bind" not in line:
        continue
    if "AF_INET" in line or "AF_INET6" in line:
        bad.append(line)
if bad:
    print("\n".join(bad[:30]))
    raise SystemExit(1)
PY

upgrade=$(mktemp -d)
hushbox --selftest write "$upgrade"
sudo apt-get install -y --reinstall "./$deb"
hushbox --selftest read "$upgrade"
test -f "$upgrade/selftest.hushbox"

"$image" --appimage-extract-and-run --selftest >/tmp/hushbox-appimage.txt
grep -q '^result: ok$' /tmp/hushbox-appimage.txt

if command -v sway >/dev/null; then
  cat > /tmp/hushbox-sway.conf <<'EOF'
default_border none
exec sleep infinity
EOF
  sway_runtime=/tmp/hushbox-sway-runtime
  rm -rf "$sway_runtime"
  mkdir -p "$sway_runtime"
  chmod 700 "$sway_runtime"
  XDG_RUNTIME_DIR=$sway_runtime WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman \
    sway -c /tmp/hushbox-sway.conf >/tmp/hushbox-sway.log 2>&1 &
  sway_pid=$!
  sleep 1
  socket=$(find "$sway_runtime" -name 'wayland-*' -printf '%f\n' | head -n 1 || true)
  if [[ -z $socket ]]; then
    echo "sway did not create a wayland socket"
    cat /tmp/hushbox-sway.log || true
    kill $sway_pid >/dev/null 2>&1 || true
    exit 1
  fi
  if ! env -u DISPLAY XDG_RUNTIME_DIR=$sway_runtime WAYLAND_DISPLAY=$socket \
    hushbox --selftest >/tmp/hushbox-wayland.txt; then
    echo "wayland selftest failed"
    cat /tmp/hushbox-wayland.txt || true
    kill $sway_pid >/dev/null 2>&1 || true
    exit 1
  fi
  grep -q '^clipboard_backend: wayland$' /tmp/hushbox-wayland.txt
  grep -q '^clipboard_exclusion: call succeeded$' /tmp/hushbox-wayland.txt
  grep -q '^result: ok$' /tmp/hushbox-wayland.txt
  echo "wayland:"
  cat /tmp/hushbox-wayland.txt
  kill $sway_pid >/dev/null 2>&1 || true
else
  echo "sway is not installed; wayland clipboard was not run"
  exit 1
fi

sudo apt-get remove -y hushbox
test -f "$marker_dir/ci-marker"
test -f "$upgrade/selftest.hushbox"
# This shell ran hushbox, so bash remembers /usr/bin/hushbox until the hash is cleared.
hash -r
if command -v hushbox >/dev/null; then
  echo "hushbox is still on PATH after uninstall: $(command -v hushbox)"
  exit 1
fi
echo "linux install selftest passed"
