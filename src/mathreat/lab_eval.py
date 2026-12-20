"""Score the framework on a lab export (real or simulated) against attack-framework ground truth.
Shared by scripts/run_lab.py and the lab console (app/lab_console.py)."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from .coordinator import Coordinator
from .evaluation import correlation_metrics, scenario_metrics
from .lab_ingest import Inventory, load_lab
from .lab_labels import label_events, load_steps
from .pipeline import Pipeline, PipelineConfig
from .scenarios import scenario_truth

ROOT = Path(__file__).resolve().parents[2]


def technique_detection(steps, findings, flagged_ids):
    """Per executed attack step: was any of its labelled events alerted / inside a flagged incident?"""
    alerted = {f.event_id for f in findings if f.is_alert}
    rows, per_tech = [], defaultdict(lambda: [0, 0, 0])
    for s in steps:
        if not s.is_attack:
            continue
        ev = set(s.labelled_events)
        row = {"scenario": s.scenario_id, "technique": s.technique, "name": s.name, "host": s.host,
               "start": s.start.isoformat(), "n_events": len(ev), "alerted": bool(ev & alerted),
               "in_flagged_incident": bool(ev & flagged_ids)}
        rows.append(row)
        if ev:                                          # steps that left no telemetry are reported, not scored
            t = per_tech[s.technique]
            t[0] += 1; t[1] += row["alerted"]; t[2] += row["in_flagged_incident"]
    scored = [r for r in rows if r["n_events"]]
    return {"steps_total": len(rows), "steps_with_telemetry": len(scored),
            "step_alert_rate": sum(r["alerted"] for r in scored) / len(scored) if scored else None,
            "step_incident_rate": sum(r["in_flagged_incident"] for r in scored) / len(scored) if scored else None,
            "per_technique": {k: {"steps": v[0], "alerted": v[1], "in_flagged_incident": v[2]} for k, v in sorted(per_tech.items(), key=lambda x: str(x[0]))},
            "steps": rows}


def evaluate_export(export_dir, *, run_id=None, llm=False, window_h=2.0, baseline_hours=2.0, pre=5, post=120,
                    flow_ts_format=None, write=True) -> dict:
    export_dir = Path(export_dir)
    run = run_id or export_dir.name.upper().replace("-", "")
    events, rep = load_lab(export_dir, run_id=run, baseline_hours=baseline_hours, flow_ts_format=flow_ts_format)
    if not events:
        raise ValueError(f"no events ingested from {export_dir}; notes: {rep.notes}")
    inv = Inventory.load(export_dir / "inventory.json")
    labels = export_dir / "labels"
    steps = load_steps(labels, run) if labels.exists() else []
    prov = label_events(events, steps, inv, pre_s=pre, post_s=post)
    pub = [e.public() for e in events]
    truth = {e.event_id: e for e in events}
    scen = scenario_truth(events)
    client, ledger = None, None
    if llm:
        from .ledger import Ledger
        from .llm import LLM
        client, ledger = LLM(), Ledger(ROOT / "results" / "lab" / "ledger.db")
    cfg = PipelineConfig(window_h=window_h, use_llm=llm, label="D" if llm else "D0")
    out = Pipeline(Coordinator.load(), client, cfg, ledger, run_id=run).run(pub)
    flagged = [r["incident"]["event_ids"] for r in out["incidents"] if r["final_verdict"] == "malicious"]
    flagged_ids = {i for ids in flagged for i in ids}
    meta_p = export_dir / "run_meta.json"
    res = {
        "run": run, "config": cfg.label, "backend": json.loads(meta_p.read_text())["backend"] if meta_p.exists() else "unknown",
        "ingest": rep.as_dict(),
        "events": len(events), "events_by_modality": dict(Counter(e.modality for e in events)),
        "labels": {"provenance": prov, "attack_scenarios": sum(v["is_attack"] for v in scen.values()),
                   "benign_scenarios": sum(not v["is_attack"] for v in scen.values()),
                   "malicious_events": sum(e.is_malicious for e in events)},
        "alerts_by_agent": dict(Counter(f.agent for f in out["findings"] if f.is_alert)),
        "incidents": len(out["incidents"]), "flagged_incidents": len(flagged),
        "scenario_metrics": scenario_metrics(flagged, truth, scen) if scen else None,
        "correlation": correlation_metrics([r["incident"] for r in out["incidents"]], truth, scen) if scen else None,
        "technique_detection": technique_detection(steps, out["findings"], flagged_ids),
        "llm_usage": out.get("usage"),
        "incident_summaries": [{"incident_id": r["incident"]["incident_id"], "verdict": r["final_verdict"],
                                "p_attack": round(r["coord"]["p_attack"], 3), "decided_by": r["decided_by"],
                                "n_events": len(r["incident"]["event_ids"]), "entities": r["incident"]["entities"][:8],
                                "labelled_scenarios": dict(Counter(truth[i].scenario_id for i in r["incident"]["event_ids"]))}
                               for r in out["incidents"]],
    }
    if write:
        dest = ROOT / "results" / "lab" / f"{run}_{cfg.label}.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")
        res["result_path"] = str(dest)
    return res
