#!/usr/bin/env bash
# Disposable GitHub runner only. The account and credentials are not secrets.
set -euo pipefail
fixture="${RUNNER_TEMP:?}/sshboss-rdp-fixture"
mkdir -p "$fixture"
sudo useradd -m -s /bin/bash rdptest
echo 'rdptest:fixture-password' | sudo chpasswd
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=SSHBoss test CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout "$fixture/ca.key" -out "$fixture/ca.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
  -keyout "$fixture/server.key" -out "$fixture/server.csr" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$fixture/ext.cnf"
openssl x509 -req -in "$fixture/server.csr" -CA "$fixture/ca.pem" -CAkey "$fixture/ca.key" \
  -CAcreateserial -days 2 -extfile "$fixture/ext.cnf" -out "$fixture/server.pem" >/dev/null 2>&1
sudo install -o xrdp -g xrdp -m 600 "$fixture/server.key" /etc/xrdp/sshboss-test.key
sudo install -o xrdp -g xrdp -m 644 "$fixture/server.pem" /etc/xrdp/sshboss-test.pem
sudo sed -i -e 's|^port=3389$|port=tcp://.:3389|' \
  -e 's|^security_layer=.*|security_layer=tls|' \
  -e 's|^certificate=.*|certificate=/etc/xrdp/sshboss-test.pem|' \
  -e 's|^key_file=.*|key_file=/etc/xrdp/sshboss-test.key|' /etc/xrdp/xrdp.ini
sudo install -d -m 1777 /tmp/sshboss-live-rdp
sudo tee /home/rdptest/.xsession >/dev/null <<'SESSION'
#!/bin/sh
openbox >/tmp/sshboss-live-rdp/window-manager.log 2>&1 &
xterm -title SSHBossRdpInput -e sh -c 'while IFS= read -r line; do printf %s "$line" >> /tmp/sshboss-live-rdp/result; done' >/tmp/sshboss-live-rdp/xterm.log 2>&1 &
timeout 20s xdotool search --sync --onlyvisible --name '^SSHBossRdpInput$' windowfocus --sync && touch /tmp/sshboss-live-rdp/ready
wait
SESSION
sudo chown rdptest:rdptest /home/rdptest/.xsession
sudo chmod 700 /home/rdptest/.xsession
sudo systemctl restart xrdp-sesman xrdp
sudo systemctl --no-pager --full status xrdp-sesman xrdp
# A separate loopback SSH daemon is the jump carrier for the same RDP server.
# The test pins this disposable daemon's actual host key before forwarding.
sudo mkdir -p /run/sshd
sudo ssh-keygen -A
sudo /usr/sbin/sshd -p 22223 -h /etc/ssh/ssh_host_ed25519_key -o ListenAddress=127.0.0.1 -o PasswordAuthentication=yes \
  -o KbdInteractiveAuthentication=no -o UsePAM=yes -o AllowTcpForwarding=yes
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{print $2}' > "$fixture/ssh-fingerprint"
