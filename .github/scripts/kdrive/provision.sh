#!/usr/bin/env bash
set -euo pipefail

sudo rm -f /usr/sbin/policy-rc.d
echo "running: useradd x2gotest, chpasswd, sshd on 127.0.0.1:22222"
sudo useradd -m -s /bin/bash x2gotest
echo 'x2gotest:fixture-password' | sudo chpasswd
if getent group x2gouser >/dev/null; then sudo usermod -a -G x2gouser x2gotest; fi
sudo mkdir -p /run/sshd
sudo ssh-keygen -A
sudo /usr/sbin/sshd -p 22222 -o ListenAddress=127.0.0.1 -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=no -o UsePAM=yes
