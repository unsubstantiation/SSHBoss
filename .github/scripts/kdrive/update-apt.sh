#!/usr/bin/env bash
set -euo pipefail

sudo systemctl stop --no-block apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
sudo systemctl kill --kill-who=all apt-daily.service apt-daily-upgrade.service unattended-upgrades.service 2>/dev/null || true
sudo systemctl stop apt-daily.service apt-daily-upgrade.service unattended-upgrades.service 2>/dev/null || true
sudo rm -f /var/lib/man-db/auto-update
printf '#!/bin/sh\nexit 101\n' | sudo tee /usr/sbin/policy-rc.d >/dev/null
sudo chmod 0755 /usr/sbin/policy-rc.d
sudo find /etc/apt/sources.list.d -maxdepth 1 -type f ! -name "ubuntu.sources" -delete 2>/dev/null || true
sudo sed -i "s|azure.archive.ubuntu.com|archive.ubuntu.com|g" /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true
for attempt in 1 2; do
  echo "attempt $attempt: sudo apt-get update -qq"
  if timeout -k 10 90 sudo apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=3 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 -o DPkg::Lock::Timeout=60 update -qq; then break; fi
  if [ "$attempt" = 2 ]; then exit 1; fi
  echo "::notice::apt index update for the KDrive fixture refused on attempt $attempt; retrying"
done
