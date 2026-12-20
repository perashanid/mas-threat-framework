#!/usr/bin/env bash
# lnx01: Linux server victim. sshd (password auth, for brute-force and lateral-movement tests),
# postfix delivering to Maildir (the e-mail modality), auditd execve logging, Wazuh agent.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
WAZUH_VERSION="${WAZUH_VERSION:-4.12}"

# --- lab accounts (lab-only passwords; the lab network is isolated)
for u in alice backup admin1; do id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"; done
echo 'alice:Lab-Alice-2026!' | chpasswd
echo 'backup:Lab-Backup-2026!' | chpasswd
echo 'admin1:Lab-Admin-2026!' | chpasswd
sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config
systemctl restart ssh

# --- mail: postfix -> Maildir for lab.local
echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
echo "postfix postfix/mailname string lab.local" | debconf-set-selections
apt-get install -y -q postfix
postconf -e "mydestination = lab.local, lnx01, localhost" "home_mailbox = Maildir/" \
            "inet_interfaces = all" "mynetworks = 127.0.0.0/8 10.10.0.0/24"
systemctl restart postfix

# --- auditd: log every execve so host process telemetry exists on Linux
apt-get install -y -q auditd
cat > /etc/audit/rules.d/mathreat.rules <<'EOF'
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b32 -S execve -k exec
EOF
augenrules --load || service auditd restart

# --- Wazuh agent (enrols with the manager on siem)
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -q
WAZUH_MANAGER="10.10.0.10" WAZUH_AGENT_NAME="lnx01" apt-get install -y -q wazuh-agent
# forward auditd records
grep -q '/var/log/audit/audit.log' /var/ossec/etc/ossec.conf || sed -i 's|</ossec_config>|  <localfile>\n    <log_format>audit</log_format>\n    <location>/var/log/audit/audit.log</location>\n  </localfile>\n</ossec_config>|' /var/ossec/etc/ossec.conf
systemctl daemon-reload && systemctl enable --now wazuh-agent
install -m 755 /vagrant/scripts/collect_mail.sh /usr/local/bin/lab-collect-mail
