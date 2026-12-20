"""Manual explanation-faithfulness study (RQ3).

  python scripts/faithfulness_labeling.py export --n 40     # writes docs/faithfulness_labeling.csv
  (two annotators fill human_supported = 1/0 and error_type independently, e.g. in Excel)
  python scripts/faithfulness_labeling.py score             # human faithfulness, hallucination rate,
                                                            # validator-vs-human agreement (Cohen's kappa)
Error types: unsupported_entity | wrong_event | overclaim | not_in_evidence | other
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import pathlib
import random
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
CSV = ROOT / "docs" / "faithfulness_labeling.csv"
COLS = ["run", "incident", "claim_idx", "claim_text", "cited_event_ids", "cited_evidence", "validator_supported",
        "validator_problems", "human_supported_A", "human_supported_B", "error_type", "notes"]


def export(n: int, seed: int = 0):
    from mathreat.agents import render_event
    from mathreat.evaluation import prepare
    reports = []
    for p in sorted(glob.glob(str(ROOT / "results" / "raw" / "D_s*.json"))):
        run = pathlib.Path(p).stem
        for inc in json.loads(pathlib.Path(p).read_text(encoding="utf-8"))["incidents"]:
            if inc.get("validation"):
                reports.append((run, inc))
    random.Random(seed).shuffle(reports)
    reports = reports[:n]
    ctx = {}
    rows = []
    for run, inc in reports:
        s = int(run.rsplit("_s", 1)[1])
        if s not in ctx:
            ctx[s] = prepare(s)[2]
        by_id = ctx[s]
        for k, c in enumerate(inc["validation"]["claims"]):
            ev = [json.dumps(render_event(by_id[i], defended=False), ensure_ascii=False) for i in c["event_ids"] if i in by_id]
            rows.append({"run": run, "incident": inc["incident_id"], "claim_idx": k, "claim_text": c["text"],
                         "cited_event_ids": " ".join(c["event_ids"]), "cited_evidence": "\n".join(ev)[:3000],
                         "validator_supported": int(c["supported"]), "validator_problems": "; ".join(c["problems"]),
                         "human_supported_A": "", "human_supported_B": "", "error_type": "", "notes": ""})
    with CSV.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, COLS); w.writeheader(); w.writerows(rows)
    print(f"{len(rows)} claims from {len(reports)} reports -> {CSV}")


def kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def score():
    rows = list(csv.DictReader(CSV.open(encoding="utf-8-sig")))
    lab = [r for r in rows if r["human_supported_A"] in ("0", "1")]
    if not lab:
        print("no labels yet"); return
    A = [int(r["human_supported_A"]) for r in lab]
    V = [int(r["validator_supported"]) for r in lab]
    out = {"labelled_claims": len(lab), "human_faithfulness": sum(A) / len(A), "hallucination_rate": 1 - sum(A) / len(A),
           "validator_human_agreement": sum(a == v for a, v in zip(A, V)) / len(A), "kappa_validator_vs_A": kappa(A, V),
           "validator_precision_on_rejections": (sum(1 for a, v in zip(A, V) if v == 0 and a == 0) / max(1, V.count(0)))}
    both = [r for r in lab if r["human_supported_B"] in ("0", "1")]
    if both:
        out["inter_annotator_kappa"] = kappa([int(r["human_supported_A"]) for r in both], [int(r["human_supported_B"]) for r in both])
    errs = {}
    for r in lab:
        if r["error_type"]:
            errs[r["error_type"]] = errs.get(r["error_type"], 0) + 1
    out["error_types"] = errs
    print(json.dumps(out, indent=1))
    (ROOT / "results" / "faithfulness_human.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["export", "score"])
    ap.add_argument("--n", type=int, default=40)
    a = ap.parse_args()
    export(a.n) if a.cmd == "export" else score()
