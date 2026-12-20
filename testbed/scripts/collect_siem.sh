#!/usr/bin/env bash
# lab-collect <run>     (on siem, after the run, adapter 1 plugged back in or not: uses /vagrant)
# Produces the export layout read by scripts/run_lab.py:
#   exports/<run>/wazuh/archives.json  zeek/dns.log  flows/flows.csv  inventory.json
set -euo pipefail
run="${1:?usage: lab-collect <run>}"
out="/vagrant/exports/$run"; mkdir -p "$out"/{wazuh,zeek,flows,labels}
lab-capture stop || true

# Wazuh archive: events from 2 h before the run start onwards (the auth baseline needs some history)
start="$(cat "$out/run_start_utc.txt")"
python3 - "$start" /var/ossec/logs/archives/archives.json "$out/wazuh/archives.json" <<'PY'
import json, sys
from datetime import datetime, timedelta, timezone
t0 = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")) - timedelta(hours=2)
n = 0
with open(sys.argv[2], encoding="utf-8", errors="replace") as src, open(sys.argv[3], "w", encoding="utf-8") as dst:
    for ln in src:
        try:
            ts = json.loads(ln)["timestamp"]
            t = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except Exception:
            continue
        if t >= t0:
            dst.write(ln); n += 1
print(f"wazuh: {n} events since {t0.isoformat()}")
PY

# Zeek DNS (JSON) and CIC-style flow features from the capture
if [ -s "$out/pcap/run.pcap" ]; then
  (cd "$out/zeek" && zeek -C -r ../pcap/run.pcap LogAscii::use_json=T && rm -f conn.log ssl.log x509.log files.log 2>/dev/null || true)
  cicflowmeter -f "$out/pcap/run.pcap" -c "$out/flows/flows.csv"
fi

cp /vagrant/inventory.json "$out/inventory.json"
echo "collected -> $out   (next: copy attack logs + benign_activities.csv into $out/labels/, collect mail on lnx01)"
