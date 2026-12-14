#!/usr/bin/env bash
# Run inside Debian 12, so the released Linux executable is linked against
# Debian's runtime rather than the newer Ubuntu runner's libraries.
set -euo pipefail
export SOURCE_DATE_EPOCH="$(git -c safe.directory="$PWD" show -s --format=%ct)"
[[ "$SOURCE_DATE_EPOCH" =~ ^[1-9][0-9]*$ ]]
npm --prefix ui ci --no-audit --no-fund
npm --prefix ui run build
cargo build --locked --release -p sshboss-tauri --features native-shell

# Do not silently ship a binary that cannot start on the declared baseline.
required="$(readelf --version-info target/release/sshboss-gui | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n 1)"
[[ -n "$required" ]]
echo "Highest required glibc symbol: $required"
dpkg --compare-versions "${required#GLIBC_}" le 2.36
if ldd target/release/sshboss-gui | grep -F 'not found'; then
  echo 'A required runtime library is missing.' >&2
  exit 1
fi

# Both the archive and the app use the same commit-derived AKST build stamp.
version=$(cargo xtask artifact-version)
bundle="target/portable-linux/sshboss"
rm -rf target/portable-linux
mkdir -p "$bundle"
install -m 0755 packaging/linux/sshboss-gui "$bundle/sshboss-gui"
install -m 0755 target/release/sshboss-gui "$bundle/sshboss-gui.bin"
# Same metadata as the .deb entry, but launchable from the extracted folder: %k is the
# desktop file path, so the script runs the sshboss-gui beside it.
{
  grep -v -e '^Exec=' -e '^TryExec=' debian/sshboss.desktop
  printf '%s\n' 'Exec=sh -c "d=\\$(dirname \\"\\$1\\"); shift; exec \\"\\$d/sshboss-gui\\" \\"\\$@\\"" sshboss %k %u'
} > "$bundle/sshboss.desktop"
install -m 0644 crates/sshboss-tauri/icons/icon.png "$bundle/sshboss.png"
archive="$(pwd)/target/release/sshboss-debian-$version.zip"
rm -f "$archive"
(cd target/portable-linux && zip -X -q -r "$archive" sshboss)

# Extract the actual deliverable and run its launcher as an unprivileged user.
# In-place mode checks that the vault is created alongside the paired files.
runuser -u nobody -- env HOME=/tmp TMPDIR=/tmp RUNNER_TEMP=/tmp WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \
  sh -eu -c '
    dir=$(mktemp -d /tmp/sshboss-bundle-smoke.XXXXXXXX)
    trap "rm -rf \"\$dir\"" EXIT
    unzip -q "$1" -d "$dir"
    test -f "$dir/sshboss/sshboss-gui"
    test -f "$dir/sshboss/sshboss-gui.bin"
    test -f "$dir/sshboss/sshboss.desktop"
    test -f "$dir/sshboss/sshboss.png"
    test "$(find "$dir" -type f | wc -l)" -eq 4
    test ! -e "$dir/sshboss/sshboss"
    "$2" desktop-container-gui-smoke "$dir/sshboss/sshboss-gui" --in-place
  ' sh "$archive" "$(pwd)/target/debug/sshboss-xtask"
