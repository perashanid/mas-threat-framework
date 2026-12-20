#!/usr/bin/env bash
# Shared Linux setup: UTC clock (labels are matched on timestamps), lab host names, base tools.
set -euo pipefail
timedatectl set-timezone UTC
cat >> /etc/hosts <<'EOF'
10.10.0.10 siem
10.10.0.21 WIN10
10.10.0.31 lnx01 mail.lab.local
EOF
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q curl gnupg apt-transport-https chrony jq python3-pip
# siem serves time to the isolated lab; the others sync from it
if [ "$(hostname)" = "siem" ]; then
  echo -e "allow 10.10.0.0/24\nlocal stratum 8" >> /etc/chrony/chrony.conf
else
  sed -i 's/^pool .*/# &/' /etc/chrony/chrony.conf
  echo "server 10.10.0.10 iburst" >> /etc/chrony/chrony.conf
fi
systemctl restart chrony
