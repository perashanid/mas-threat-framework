"""Verify the lab ingest adapters on REAL tool output, not just synthetic fixtures.

The network sensor in the lab runs CICFlowMeter; CIC-IDS2017 is genuine CICFlowMeter output, so its
real CSV header is the authoritative test of the flow column mapping. The e-mail modality ingests real
messages, so the SpamAssassin / Nazario corpora test the MIME parser. These data live under data/raw/
(gitignored, ~0.3 GB), so every test skips cleanly when the data or trained models are absent.
"""
import csv
import pathlib
import tarfile

import joblib
import pytest

from mathreat.lab_ingest import IngestReport, Inventory, read_flows, read_mail

ROOT = pathlib.Path(__file__).resolve().parents[1]
CIC = ROOT / "data" / "raw" / "cicids2017" / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
HAM = ROOT / "data" / "raw" / "email" / "20030228_easy_ham.tar.bz2"
NETMODEL = ROOT / "models" / "network_xgb.joblib"

needs_cic = pytest.mark.skipif(not (CIC.exists() and NETMODEL.exists()), reason="CIC-IDS2017 CSV / network model not present")
needs_ham = pytest.mark.skipif(not HAM.exists(), reason="SpamAssassin corpus not present")


@needs_cic
def test_flow_mapping_on_real_cicids2017_header():
    from mathreat.lab_ingest import map_flow_columns
    feats = joblib.load(NETMODEL)["features"]
    with CIC.open(encoding="utf-8", errors="replace") as fh:
        header = next(csv.reader(fh))
    _, _, missing = map_flow_columns(header, feats)
    assert missing == [], f"real CIC-IDS2017 header failed to map {len(missing)} model features: {missing}"


@needs_cic
def test_flow_ingest_on_real_feature_values(tmp_path):
    """Real CIC feature rows + the identifier/timestamp columns live CICFlowMeter output carries."""
    feats = joblib.load(NETMODEL)["features"]
    with CIC.open(encoding="utf-8", errors="replace") as fh:
        rd = csv.reader(fh)
        header = [h.strip() for h in next(rd)]
        rows = [next(rd) for _ in range(200)]
    live = tmp_path / "cic_live.csv"
    with live.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Src IP", "Dst IP", "Dst Port", "Timestamp"] + header)
        for i, r in enumerate(rows):
            w.writerow([f"10.10.0.{20 + i % 5}", "10.10.0.50", r[0].strip(), f"04/12/2026 10:{i % 60:02d}:00 AM"] + r)
    rep = IngestReport()
    events = read_flows(live, feats, Inventory(), rep)
    assert len(events) == 200 and not rep.skipped
    assert rep.net_features_mapped == len(feats)
    e = events[0]
    assert e.src_ip == "10.10.0.20" and e.modality == "network"
    assert sum(1 for v in e.features.values() if v != 0) > 20          # real flows have many non-zero features


@needs_ham
def test_email_ingest_on_real_corpus_messages(tmp_path):
    maildir = tmp_path / "mail" / "new"
    maildir.mkdir(parents=True)
    n = 0
    with tarfile.open(HAM) as tf:
        for m in tf.getmembers():
            if m.isfile() and n < 5:
                (maildir / f"ham_{n}.eml").write_bytes(tf.extractfile(m).read())
                n += 1
    rep = IngestReport()
    mails = read_mail(tmp_path / "mail", rep)
    assert len(mails) == n and n >= 3
    for e in mails:
        assert e.modality == "email" and e.event_type == "email_delivered"
        assert e.details.get("from") and e.ts                          # real From + a parseable Date
