#!/usr/bin/env bash
set -euo pipefail

sudo rm -f /var/lib/man-db/auto-update
for attempt in 1 2; do
  echo "attempt $attempt: apt-get install the X2Go server, KDrive, sshd and xterm"
  sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a timeout -k 10 60 dpkg --configure -a || true
  if sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a timeout -k 10 150 apt-get install -y -q --no-install-recommends \
       -o Dpkg::Use-Pty=0 -o APT::Color=0 -o Acquire::ForceIPv4=true -o DPkg::Lock::Timeout=60 \
       -o DPkg::Options::=--force-confdef -o DPkg::Options::=--force-confold \
       -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=3 \
       x2goserver x2goserver-xsession x2goserver-x2gokdrive xserver-x2gokdrive dbus-x11 openssh-server xterm xdotool x11-xkb-utils xkb-data xfonts-base; then break; fi
  if [ "$attempt" = 2 ]; then exit 1; fi
  echo "::notice::the X2Go and KDrive packages refused or hung on attempt $attempt; retrying"
done
