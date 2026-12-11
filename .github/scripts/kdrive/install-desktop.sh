#!/usr/bin/env bash
set -euo pipefail

sudo rm -f /var/lib/man-db/auto-update
for attempt in 1 2; do
  echo "attempt $attempt: apt-get install xfce4 session packages"
  sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a timeout -k 10 60 dpkg --configure -a || true
  if sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a timeout -k 10 210 apt-get install -y -q --no-install-recommends \
       -o Dpkg::Use-Pty=0 -o APT::Color=0 -o Acquire::ForceIPv4=true -o DPkg::Lock::Timeout=60 \
       -o DPkg::Options::=--force-confdef -o DPkg::Options::=--force-confold \
       -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=3 \
       xfce4 xfce4-session xfwm4 xfce4-panel xfdesktop4 xfce4-settings x11-xserver-utils; then break; fi
  if [ "$attempt" = 2 ]; then exit 1; fi
  echo "::notice::the desktop session packages refused or hung on attempt $attempt; retrying"
done
