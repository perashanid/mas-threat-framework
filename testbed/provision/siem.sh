#!/usr/bin/env bash
# siem: Wazuh all-in-one (manager + indexer + dashboard), full event archiving, packet capture,
# Zeek and CICFlowMeter for post-run processing, and the MITRE Caldera server.
# Commands follow the vendors' documented installs; verify versions against their current docs.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
WAZUH_VERSION="${WAZUH_VERSION:-4.12}"

# --- Wazuh all-in-one (-i: skip the hardware check; 4 GB is below Wazuh's recommendation but works for a lab)
cd /root
curl -sSfO "https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh"
bash ./wazuh-install.sh -a -i | tee /root/wazuh-install.log
tar -xOf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt > /root/wazuh-passwords.txt || true
# Archive EVERY event (not only Wazuh alerts): the framework's own detectors must see raw telemetry.
sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' /var/ossec/etc/ossec.conf
systemctl restart wazuh-manager

# --- packet capture + Zeek (openSUSE build service, the Zeek project's binary packages)
apt-get install -y -q tcpdump
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' > /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
apt-get update -q && apt-get install -y -q zeek
ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek

# --- CICFlowMeter (Python port) to compute CIC-style flow features from the capture.
# NOTE: the network model was trained on features from the original Java CICFlowMeter; the Python
# port differs in places. run_lab.py reports feature coverage; compare distributions before trusting it.
pip3 install -q cicflowmeter

# --- MITRE Caldera server (adversary emulation), bound to the internal lab interface
apt-get install -y -q git python3-venv nodejs npm
if [ ! -d /opt/caldera ]; then
  git clone --recursive https://github.com/mitre/caldera.git /opt/caldera
  python3 -m venv /opt/caldera/.venv
  /opt/caldera/.venv/bin/pip install -q --upgrade pip
fi
# Caldera's default branch sometimes pins an unreleased dependency (seen: dnspython==2.9.2, which is not
# on PyPI). Relax any such pin to the latest available, and never let a Caldera dep issue abort the whole
# provisioner -- Wazuh/Zeek are what the detection pipeline needs; Caldera is the (optional) attack driver.
sed -i -E 's/^dnspython==.*/dnspython/' /opt/caldera/requirements.txt 2>/dev/null || true
if ! /opt/caldera/.venv/bin/pip install -q -r /opt/caldera/requirements.txt; then
  echo "WARNING: Caldera Python dependencies did not fully install. Wazuh and Zeek are unaffected."
  echo "         Fix Caldera deps later: cd /opt/caldera && .venv/bin/pip install -r requirements.txt"
fi
echo "Caldera: cd /opt/caldera && .venv/bin/python server.py --build   (first start builds the UI)"
echo "Change Caldera's default credentials in conf/local.yml before the first run."

install -m 755 /vagrant/scripts/capture.sh /usr/local/bin/lab-capture
install -m 755 /vagrant/scripts/collect_siem.sh /usr/local/bin/lab-collect
