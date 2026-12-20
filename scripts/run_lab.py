"""Run the framework on telemetry exported from the isolated lab and score it against
attack-framework ground truth.

    python scripts/run_lab.py testbed/exports/run01                 # D0: detectors + correlation + coordinator
    python scripts/run_lab.py testbed/exports/run01 --llm           # D : + LLM investigation (needs GEMINI_API_KEY)

Export layout: src/mathreat/lab_ingest.py; labels: src/mathreat/lab_labels.py. Writes results/lab/<run>_<cfg>.json.
"""
from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mathreat.lab_eval import evaluate_export     # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("export_dir", type=pathlib.Path)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--llm", action="store_true", help="run config D (LLM investigation) instead of D0")
    ap.add_argument("--window-h", type=float, default=2.0)
    ap.add_argument("--baseline-hours", type=float, default=2.0, help="auth learning period for first-time logons")
    ap.add_argument("--pre", type=int, default=5, help="seconds before a step that still count as the step")
    ap.add_argument("--post", type=int, default=120, help="seconds after a step that still count as the step")
    ap.add_argument("--flow-ts-format", default=None, help="strptime format if CICFlowMeter timestamps are ambiguous")
    a = ap.parse_args()
    try:
        res = evaluate_export(a.export_dir, run_id=a.run_id, llm=a.llm, window_h=a.window_h, baseline_hours=a.baseline_hours,
                              pre=a.pre, post=a.post, flow_ts_format=a.flow_ts_format)
    except ValueError as e:
        sys.exit(str(e))
    ing, td, sm = res["ingest"], res["technique_detection"], res["scenario_metrics"] or {}
    print(f"{res['run']} [{res['config']}] backend={res['backend']} events={res['events']} {res['events_by_modality']}")
    print(f"  network model features mapped: {ing['net_features_mapped']}/{ing['net_features_expected']}")
    print(f"  labels: {res['labels']['provenance']}  attack scenarios={res['labels']['attack_scenarios']} "
          f"benign={res['labels']['benign_scenarios']}")
    print(f"  alerts by agent: {res['alerts_by_agent']}  incidents={res['incidents']} flagged={res['flagged_incidents']}")
    if sm:
        print(f"  scenario: P={sm['precision']:.2f} R={sm['recall']:.2f} F1={sm['f1']:.2f} benignFPR={sm['benign_fpr']:.2f}")
    if td["steps_with_telemetry"]:
        print(f"  attack steps with telemetry: {td['steps_with_telemetry']}/{td['steps_total']}  "
              f"alerted={td['step_alert_rate']:.2f}  in flagged incident={td['step_incident_rate']:.2f}")
    for n in ing["notes"]:
        print("  note:", n)
    print("  ->", res["result_path"])


if __name__ == "__main__":
    main()
