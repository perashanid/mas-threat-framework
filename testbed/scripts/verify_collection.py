"""Verify a lab export is complete and ingestible BEFORE tearing down the VMs.

    python testbed/scripts/verify_collection.py testbed/exports/run01

Checks the export files are present, ingests them, and reports per-modality event counts, network
feature coverage, the collected time span (a clock-skew sanity check) and whether ground-truth label
files are present. It scores nothing and launches nothing — it tells you whether a run is worth
scoring with run_lab.py, while the lab is still up to re-collect if not.
"""
from __future__ import annotations

import pathlib
import sys
from datetime import datetime

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from mathreat.lab_ingest import load_lab      # noqa: E402

EXPECTED = {"wazuh/archives.json": "host + auth telemetry (Wazuh)",
            "inventory.json": "host inventory (IP -> name, roles)"}
OPTIONAL = {"flows/": "network flows (CICFlowMeter)", "zeek/dns.log": "DNS (Zeek)",
            "mail/": "e-mail (Maildir / .eml)", "files/pe_features.jsonl": "PE features"}


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: verify_collection.py <export_dir>")
    d = pathlib.Path(sys.argv[1])
    if not d.exists():
        sys.exit(f"no such export: {d}")
    problems, warnings = [], []

    print(f"== Verifying {d} ==")
    for rel, what in EXPECTED.items():
        ok = (d / rel).exists()
        print(f"  [{'ok ' if ok else 'MISS'}] {rel:28} {what}")
        if not ok:
            problems.append(f"missing {rel} ({what})")
    for rel, what in OPTIONAL.items():
        ok = (d / rel).exists()
        print(f"  [{'ok ' if ok else '--  '}] {rel:28} {what}")

    labels = d / "labels"
    logs = [p for p in labels.glob("*") if p.suffix in (".csv", ".json")] if labels.exists() else []
    attack_logs = [p for p in logs if p.name != "benign_activities.csv"]
    print(f"  [{'ok ' if attack_logs else 'MISS'}] labels/                      "
          f"{len(attack_logs)} attack log(s), benign_activities.csv={'yes' if (labels / 'benign_activities.csv').exists() else 'no'}")
    if not attack_logs:
        problems.append("no attack execution logs in labels/ (Atomic CSV / Caldera report) — no ground truth")

    try:
        events, rep = load_lab(d, run_id="VERIFY")
    except Exception as e:
        sys.exit(f"\nINGEST FAILED: {e}")

    print("\n== Ingested telemetry ==")
    by_mod = rep.counts
    for mod in ("email", "host", "auth", "network", "file"):
        n = sum(v for k, v in by_mod.items() if k.startswith(mod))
        print(f"  {mod:9} {n:6} events")
        if n == 0:
            warnings.append(f"no {mod} events (the {mod} detector will contribute nothing)")
    print(f"  network model features mapped: {rep.net_features_mapped}/{rep.net_features_expected}")
    if rep.net_features_expected and rep.net_features_mapped < rep.net_features_expected * 0.5:
        warnings.append(f"only {rep.net_features_mapped}/{rep.net_features_expected} network features mapped; "
                        "the network model will see mostly zeros")

    if events:
        ts = [datetime.fromisoformat(e.ts) for e in events]
        span_h = (max(ts) - min(ts)).total_seconds() / 3600
        print(f"  time span: {min(ts)} .. {max(ts)}  ({span_h:.1f} h)")
        if span_h < 0.05:
            warnings.append("events span under 3 minutes — check VM clocks are synced to siem (UTC)")
        if span_h > 72:
            warnings.append("events span over 3 days — likely a clock-skew outlier; check chronyc/w32tm")
    for n in rep.notes:
        print("  note:", n)

    print()
    if warnings:
        print("WARNINGS:\n  - " + "\n  - ".join(warnings))
    if problems:
        print("INCOMPLETE — re-collect before tearing down the VMs:\n  - " + "\n  - ".join(problems))
        sys.exit(1)
    print(f"READY — {len(events)} events ingest cleanly. Score with:\n  python scripts/run_lab.py {d}")


if __name__ == "__main__":
    main()
