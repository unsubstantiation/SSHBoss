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

# Exercise a real fresh vault next to a copied executable as an unprivileged
# user. The test-only WebKit sandbox override is needed inside CI's container;
# it is not set by the application or the packaged binary.
runuser -u nobody -- env HOME=/tmp TMPDIR=/tmp RUNNER_TEMP=/tmp WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \
  target/debug/sshboss-xtask desktop-container-gui-smoke target/release/sshboss-gui
