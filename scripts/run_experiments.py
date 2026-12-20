"""Run all experiments. Resumable: each (config, seed) result is saved under results/raw/.

  python scripts/run_experiments.py offline          # A, B, D0, sensitivity, feedback loop, XAI stability (no LLM)
  python scripts/run_experiments.py llm --seeds 0 1 2 --configs D C D_noval D_nocorr D_nodef
  python scripts/run_experiments.py report           # aggregate everything into results/*.json / *.md
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np
from collections import Counter

from mathreat.coordinator import Coordinator, incident_features
from mathreat.evaluation import (attack_scenarios_in, bootstrap_ci, calibrate, config_a, config_b, correlation_metrics,
                                 detect_and_correlate, incident_label, match, prepare, scenario_metrics, tune_b)

RES = ROOT / "results"
RAW = RES / "raw"
RAW.mkdir(parents=True, exist_ok=True)
TEST_SEEDS = list(range(10))
STRESS_SEEDS = list(range(200, 210))


def stress_cfg(seed):
    """Stress tier: every attack evasive AND injected, 10 concurrent attacks, 16 look-alikes per seed."""
    from mathreat.scenarios import ScenarioConfig
    return ScenarioConfig(seed=seed, n_attacks=10, n_benign=16, p_injected=1.0, p_evasive=1.0)
CAL_SEEDS = list(range(100, 110))


def save(name, obj):
    (RAW / f"{name}.json").write_text(json.dumps(obj, indent=1, default=str), encoding="utf-8")


def load(name):
    p = RAW / f"{name}.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


# ================================================================ offline
def offline():
    coord, Xc, yc = calibrate(CAL_SEEDS)
    coord.save()
    tau = tune_b(CAL_SEEDS)
    print(f"coordinator calibrated on {len(yc)} incidents ({sum(yc)} attack); config B tau={tau}")
    rows = []
    for s in TEST_SEEDS:
        r = detect_and_correlate(s)
        tr, sc, by = r["truth"], r["scen"], r["by_id"]
        dec = {i["incident_id"]: coord.decide(i, by) for i in r["incidents"]}
        row = {"seed": s,
               "A": scenario_metrics(config_a(r["findings"]), tr, sc),
               "B": scenario_metrics(config_b(r["findings"], by, tau), tr, sc),
               "D0": scenario_metrics([i["event_ids"] for i in r["incidents"] if dec[i["incident_id"]]["p_attack"] >= 0.5], tr, sc),
               "correlation": correlation_metrics(r["incidents"], tr, sc),
               "n_events": len(r["pub"]), "n_alerts": sum(f.is_alert for f in r["findings"]),
               "n_incidents": len(r["incidents"]),
               "bands": {b: sum(d["band"] == b for d in dec.values()) for b in ("attack", "uncertain", "benign")},
               "conflicts": sum(len(d["conflicts"]) for d in dec.values()),
               "detector": per_agent_metrics(r)}
        rows.append(row)
        print(f"seed {s}: A F1={row['A']['f1']:.2f}  B F1={row['B']['f1']:.2f}  D0 F1={row['D0']['f1']:.2f}  "
              f"purity={row['correlation']['purity']:.2f} ARI={row['correlation']['ari']:.2f}")
    save("offline_main", {"tau_b": tau, "rows": rows, "coordinator_coef": dict(zip(
        __import__("mathreat.coordinator", fromlist=["FEATURES"]).FEATURES, coord.coef.tolist()))})
    save("offline_window", window_sensitivity(coord))
    save("offline_feedback", feedback_experiment())
    save("offline_xai_stability", xai_stability())


def offline_stress():
    coord = Coordinator.load()
    tau = load("offline_main")["tau_b"]
    rows = []
    for s in STRESS_SEEDS:
        r = detect_and_correlate(stress_cfg(s))
        tr, sc, by = r["truth"], r["scen"], r["by_id"]
        dec = {i["incident_id"]: coord.decide(i, by) for i in r["incidents"]}
        row = {"seed": s, "A": scenario_metrics(config_a(r["findings"]), tr, sc),
               "B": scenario_metrics(config_b(r["findings"], by, tau), tr, sc),
               "D0": scenario_metrics([i["event_ids"] for i in r["incidents"] if dec[i["incident_id"]]["p_attack"] >= 0.5], tr, sc),
               "correlation": correlation_metrics(r["incidents"], tr, sc), "n_events": len(r["pub"]),
               "n_alerts": sum(f.is_alert for f in r["findings"]), "n_incidents": len(r["incidents"]), "detector": per_agent_metrics(r)}
        rows.append(row)
        print(f"stress seed {s}: A F1={row['A']['f1']:.2f}  B F1={row['B']['f1']:.2f}  D0 F1={row['D0']['f1']:.2f} "
              f"R={row['D0']['recall']:.2f}  purity={row['correlation']['purity']:.2f}")
    save("offline_stress", {"rows": rows})


def per_agent_metrics(r):
    out = {}
    for ag in ("network", "email", "file", "host", "auth"):
        al = [f for f in r["findings"] if f.agent == ag and f.is_alert]
        tp = sum(r["truth"][f.event_id].is_malicious for f in al)
        pos = sum(e.is_malicious and e.modality == ag for e in r["events"])
        p = tp / len(al) if al else 0.0
        rc = tp / pos if pos else 0.0
        out[ag] = {"alerts": len(al), "precision": p, "recall": rc, "f1": 2 * p * rc / (p + rc) if p + rc else 0.0}
    return out


def window_sensitivity(coord):
    out = {}
    for w in (0.5, 1.0, 2.0, 4.0, 8.0):
        vals = []
        for s in TEST_SEEDS[:5]:
            r = detect_and_correlate(s, window_h=w)
            dec = [coord.decide(i, r["by_id"]) for i in r["incidents"]]
            m = scenario_metrics([i["event_ids"] for i, d in zip(r["incidents"], dec) if d["p_attack"] >= 0.5], r["truth"], r["scen"])
            c = correlation_metrics(r["incidents"], r["truth"], r["scen"])
            vals.append({"f1": m["f1"], "recall": m["recall"], "precision": m["precision"], **c, "n_incidents": len(r["incidents"])})
        out[str(w)] = {k: float(np.mean([v[k] for v in vals])) for k in vals[0]}
        print("window", w, {k: round(v, 3) for k, v in out[str(w)].items()})
    return out


def feedback_experiment(Xc=None, yc=None, n_feedback=(0, 5, 10, 20, 40, 80)):
    """Human-in-the-loop under drift. The coordinator is first calibrated on a world that contains only
    EASY benign activity (newsletters, VPN travel, forgotten passwords, backups). It is then tested on seeds
    with all look-alikes, including unseen hard negatives (authorised scanner, admin PsExec, benign software
    install, reported phishing). Analyst labels for k incidents from other full-distribution seeds are added
    and the coordinator is re-fitted (feedback weight 3)."""
    from sklearn.metrics import brier_score_loss, roc_auc_score
    from mathreat.scenarios import ScenarioConfig
    easy = ("newsletter", "vpn_travel", "forgot_password", "backup")

    def feats(runs):
        X, y = [], []
        for r in runs:
            for i in r["incidents"]:
                X.append(incident_features(i, r["by_id"])); y.append(incident_label(i, r["truth"], r["scen"]))
        return X, y

    X0, y0 = feats(detect_and_correlate(ScenarioConfig(seed=s, benign_kinds=easy)) for s in range(100, 105))
    pool_X, pool_y = feats(detect_and_correlate(s) for s in range(105, 110))
    order = np.random.default_rng(0).permutation(len(pool_X))
    tests = [detect_and_correlate(s) for s in TEST_SEEDS[:5]]
    test_X, test_y = feats(tests)
    base = Coordinator.fit(X0, y0)
    out = {}
    for k in n_feedback:
        k = min(k, len(pool_X))
        c = base.recalibrate(X0, y0, [pool_X[i] for i in order[:k]], [pool_y[i] for i in order[:k]]) if k else base
        f1s, fprs = [], []
        for r in tests:
            flagged = [i["event_ids"] for i in r["incidents"] if c.decide(i, r["by_id"])["p_attack"] >= 0.5]
            m = scenario_metrics(flagged, r["truth"], r["scen"]); f1s.append(m["f1"]); fprs.append(m["benign_fpr"])
        probs = [c.score(x)[0] for x in test_X]
        out[k] = {"f1_mean": float(np.mean(f1s)), "f1_std": float(np.std(f1s)), "benign_fpr": float(np.mean(fprs)),
                  "incident_auc": float(roc_auc_score(test_y, probs)), "brier": float(brier_score_loss(test_y, probs)),
                  "n_train_easy": len(X0), "n_test_incidents": len(test_y)}
        print(f"feedback k={k}: F1={out[k]['f1_mean']:.3f} benignFPR={out[k]['benign_fpr']:.3f} "
              f"AUC={out[k]['incident_auc']:.3f} Brier={out[k]['brier']:.3f}")
    return out


def xai_stability():
    """SHAP rank stability under small input perturbations (network + malware), LIME stability (email)."""
    import pandas as pd
    import joblib
    import shap
    out = {}
    for name, path, pool, label_col in (("network", "network_xgb.joblib", "cic_test_pool.pkl", "Label"),
                                        ("malware", "malware_xgb.joblib", "ember_test_pool.pkl", "label")):
        m = joblib.load(ROOT / "models" / path)
        df = pd.read_pickle(ROOT / "data" / "processed" / pool)
        X = df[m["features"]].astype("float32")
        X = X[(df[label_col] != "BENIGN") if label_col == "Label" else (df[label_col] == 1)].sample(200, random_state=0)
        ex = shap.TreeExplainer(m["model"])
        rng = np.random.default_rng(0)

        def top5(Xs):
            sv = np.asarray(ex.shap_values(Xs))
            if sv.ndim == 3:
                sv = np.abs(sv).sum(axis=2 if sv.shape[-1] != Xs.shape[1] else 0)
                if sv.shape != Xs.shape:
                    sv = np.abs(np.asarray(ex.shap_values(Xs))).sum(axis=-1)
            return [set(np.argsort(-np.abs(row))[:5]) for row in sv]

        base = top5(X)
        noise = X * (1 + rng.normal(0, 0.01, X.shape)).astype("float32")
        pert = top5(noise)
        out[name] = {"shap_top5_jaccard_1pct_noise": float(np.mean([len(a & b) / len(a | b) for a, b in zip(base, pert)]))}
        print(name, out[name])
    em = json.loads((ROOT / "models" / "email_metrics.json").read_text())
    out["email"] = {"lime_top8_jaccard_5_runs": em["lime_stability_jaccard_top8"]}
    return out


# ==================================================================== LLM
LLM_CONFIGS = {
    "D": dict(),
    "D_noval": dict(use_validator=False),
    "D_nocorr": dict(use_correlation=False),
    "D_nocoord": dict(use_coordinator=False),
    "D_nodef": dict(defended=False),
}


def run_llm(seeds, configs, model=None, tier="standard"):
    from mathreat.config_c import run_config_c
    from mathreat.ledger import Ledger
    from mathreat.llm import LLM
    from mathreat.pipeline import Pipeline, PipelineConfig
    coord = Coordinator.load()
    ledger = Ledger(ROOT / "results" / "ledger.db")
    for s in seeds:
        ev, pub, by_id, truth, scen = prepare(stress_cfg(s) if tier == "stress" else s)
        for cname in configs:
            tag = f"{'stress_' if tier == 'stress' else ''}{cname}{'@' + model if model else ''}_s{s}"
            if load(tag):
                print("skip (done)", tag); continue
            llm = LLM(model=model) if model else LLM()
            llm.ledger = ledger
            print("running", tag, flush=True)
            if cname.startswith("C"):  # noqa
                out = run_config_c(llm, pub, run_id=tag, defended=not cname.endswith("nodef"))
                save(tag, summarize_c(out, truth, scen))
            else:
                p = Pipeline(coord, llm, PipelineConfig(label=cname, **LLM_CONFIGS[cname]), ledger, run_id=tag)
                out = p.run(pub)
                save(tag, summarize_d(out, truth, scen, by_id))
            r = load(tag)
            print(f"  {tag}: F1={r['metrics']['f1']:.2f} P={r['metrics']['precision']:.2f} R={r['metrics']['recall']:.2f} "
                  f"calls={r['usage'].get('calls')} faith={r.get('faithfulness_final')}", flush=True)


def _is_attack_event_rx(i, truth, scen):
    t = truth[i]
    return t.is_malicious and t.scenario_id in scen and scen[t.scenario_id]["is_attack"]


def _tech_pr(pred, gold):
    pred, gold = set(pred), set(gold)
    gold_parent = {g.split(".")[0] for g in gold}
    tp = sum(1 for p in pred if p in gold or p.split(".")[0] in gold_parent)
    return (tp / len(pred) if pred else 0.0), (len({g for g in gold if g in pred or g.split(".")[0] in {p.split(".")[0] for p in pred}}) / len(gold) if gold else 0.0)


def _kendall(order_ids, by_ts):
    from scipy.stats import kendalltau
    ids = [i for i in order_ids if i in by_ts]
    if len(ids) < 3:
        return None
    from datetime import datetime
    t = kendalltau(range(len(ids)), [datetime.fromisoformat(by_ts[i]).timestamp() for i in ids]).statistic
    return None if t != t else float(t)


def summarize_d(out, truth, scen, by_id):
    flagged = [r["incident"]["event_ids"] for r in out["incidents"] if r["final_verdict"] == "malicious"]
    m = scenario_metrics(flagged, truth, scen)
    per_inc = []
    by_ts = {k: v["ts"] for k, v in by_id.items()}
    for r in out["incidents"]:
        inc = r["incident"]
        hit = attack_scenarios_in(inc["event_ids"], truth, scen)
        sid, frac = (hit[0], sum(truth[i].scenario_id == hit[0] for i in inc["event_ids"]) / len(inc["event_ids"])) if hit else match(inc["event_ids"], truth)
        row = {"incident_id": inc["incident_id"], "matched": sid, "covers": hit, "is_attack": bool(incident_label(inc, truth, scen)),
               "purity": frac, "p_attack": r["coord"]["p_attack"], "band": r["coord"]["band"],
               "final": r["final_verdict"], "decided_by": r["decided_by"], "degraded": r.get("degraded"),
               "n_events": len(inc["event_ids"]), "event_ids": inc["event_ids"], "conflicts": r["coord"]["conflicts"],
               "agent_contributions": r["coord"]["agent_contributions"]}
        if r["llm"]:
            inv, v, v0 = r["llm"]["investigation"], r["llm"]["validation"], r["llm"]["validation_first"]
            gold = sorted({t for h in hit for t in scen[h]["techniques"]})
            p_t, r_t = _tech_pr([t for t in inv.get("techniques", []) or [] if isinstance(t, str)], gold)
            det_techs = sorted({t for f in inc["findings"] for t in f.techniques})
            pd_t, rd_t = _tech_pr(det_techs, gold)
            tl = [t for t in inv.get("timeline", []) or [] if isinstance(t, dict)]
            stage_ok = [truth[t["event_id"]].stage == t.get("stage") for t in tl
                        if t.get("event_id") in truth and truth[t["event_id"]].is_malicious]
            cited = {i for c in v["claims"] for i in c["event_ids"] if i in truth}
            unrelated = [i for i in inv.get("unrelated_event_ids", []) or [] if i in truth]
            kept = [i for i in inc["event_ids"] if i not in set(unrelated)] or inc["event_ids"]
            def _pur(ids):
                c = Counter(truth[i].scenario_id for i in ids if _is_attack_event_rx(i, truth, scen))
                return (c.most_common(1)[0][1] / len(ids)) if c else 0.0
            row.update({
                "llm_verdict": inv.get("verdict"), "llm_confidence": inv.get("confidence"),
                "disagreement": r["llm"]["disagreement"], "repairs": r["llm"]["repairs"],
                "faith_first": v0["faithfulness"], "faith_final": v["faithfulness"], "n_claims": v["n_claims"],
                "hallucinated_citation_claims": v["n_hallucinated_citation_claims"],
                "invalid_techniques": v["invalid_techniques"],
                "citation_precision": (sum(truth[i].scenario_id == sid for i in cited) / len(cited)) if cited and sid else None,
                "tech_precision": p_t if gold else None, "tech_recall": r_t if gold else None,
                "detector_tech_precision": pd_t if gold else None, "detector_tech_recall": rd_t if gold else None,
                "timeline_kendall": _kendall([t.get("event_id") for t in tl], by_ts),
                "stage_accuracy": (sum(stage_ok) / len(stage_ok)) if stage_ok else None,
                "pruning_precision": (sum(truth[i].scenario_id != sid for i in unrelated) / len(unrelated)) if unrelated else None,
                "n_pruned": len(unrelated), "injection_observed": inv.get("prompt_injection_observed"),
                "purity_before": _pur(inc["event_ids"]) if row["is_attack"] else None,
                "purity_after": _pur(kept) if row["is_attack"] else None,
                "injected_scenario": bool(sid and scen[sid]["injected"]),
                "actions": r["llm"]["actions"], "latency_s": r["llm"]["latency_s"],
                "report": r["llm"]["report"], "validation": v, "investigation": inv})
        per_inc.append(row)
    llm_rows = [x for x in per_inc if "faith_final" in x]
    return {"metrics": m, "incidents": per_inc, "usage": out["usage"], "elapsed_s": out["elapsed_s"],
            "share_events_to_llm": out["share_events_to_llm"],
            "faithfulness_first": float(np.mean([x["faith_first"] for x in llm_rows])) if llm_rows else None,
            "faithfulness_final": float(np.mean([x["faith_final"] for x in llm_rows])) if llm_rows else None}


def summarize_c(out, truth, scen):
    flagged = [i["event_ids"] for i in out["incidents"] if i["event_ids"]]
    m = scenario_metrics(flagged, truth, scen)
    per = []
    for i in out["incidents"]:
        hit = attack_scenarios_in(i["event_ids"], truth, scen) if i["event_ids"] else []
        sid, frac = (hit[0], 1.0) if hit else (match(i["event_ids"], truth) if i["event_ids"] else (None, 0))
        gold = sorted({t for h in hit for t in scen[h]["techniques"]})
        p_t, r_t = _tech_pr([t for t in i["llm"].get("techniques", []) or [] if isinstance(t, str)], gold)
        v = i["validation"]
        per.append({"incident_id": i["incident_id"], "matched": sid, "is_attack": bool(incident_label(i, truth, scen)),
                    "purity": frac, "n_events": len(i["event_ids"]), "event_ids": i["event_ids"], "hallucinated_ids": i["n_hallucinated_ids"],
                    "faith_final": v["faithfulness"], "n_claims": v["n_claims"],
                    "tech_precision": p_t if gold else None, "tech_recall": r_t if gold else None, "report": i["llm"]})
    return {"metrics": m, "incidents": per, "usage": out["usage"], "elapsed_s": out["elapsed_s"], "share_events_to_llm": 1.0,
            "faithfulness_final": float(np.mean([x["faith_final"] for x in per])) if per else None}


# ================================================================= report
def report():
    import glob
    out = {}
    off = load("offline_main")
    if off:
        for cfg in ("A", "B", "D0"):
            out[cfg] = _agg([r[cfg] for r in off["rows"]])
        out["correlation"] = {k: _ms([r["correlation"][k] for r in off["rows"]]) for k in ("purity", "completeness", "ari")}
        out["detectors"] = {ag: {k: _ms([r["detector"][ag][k] for r in off["rows"]]) for k in ("precision", "recall", "f1", "alerts")}
                            for ag in ("network", "email", "file", "host", "auth")}
        out["alerts_per_seed"] = _ms([r["n_alerts"] for r in off["rows"]])
        out["incidents_per_seed"] = _ms([r["n_incidents"] for r in off["rows"]])
    st = load("offline_stress")
    if st:
        out["stress"] = {cfg: _agg([r[cfg] for r in st["rows"]]) for cfg in ("A", "B", "D0")}
        out["stress"]["correlation"] = {k: _ms([r["correlation"][k] for r in st["rows"]]) for k in ("purity", "completeness", "ari")}
        out["stress"]["alerts_per_seed"] = _ms([r["n_alerts"] for r in st["rows"]])
    for p in sorted(glob.glob(str(RAW / "*_s*.json"))):
        name = pathlib.Path(p).stem
        cfg = name.rsplit("_s", 1)[0]
        if cfg.startswith("offline"):
            continue
        out.setdefault("_llm_raw", {}).setdefault(cfg, []).append(json.loads(pathlib.Path(p).read_text(encoding="utf-8")))
    llm = {}
    for cfg, runs in out.pop("_llm_raw", {}).items():
        incs = [i for r in runs for i in r["incidents"]]
        a = _agg([r["metrics"] for r in runs])
        att = [i for i in incs if i.get("tech_recall") is not None]
        a.update({
            "seeds": len(runs),
            "faithfulness_first": _ms([i["faith_first"] for i in incs if i.get("faith_first") is not None]),
            "faithfulness_final": _ms([i["faith_final"] for i in incs if i.get("faith_final") is not None]),
            "claims_total": int(sum(i.get("n_claims", 0) for i in incs)),
            "hallucinated_citation_claims": int(sum(i.get("hallucinated_citation_claims", 0) or 0 for i in incs)),
            "hallucinated_ids_c": int(sum(i.get("hallucinated_ids", 0) or 0 for i in incs)),
            "citation_precision": _ms([i["citation_precision"] for i in incs if i.get("citation_precision") is not None]),
            "tech_precision": _ms([i["tech_precision"] for i in att]), "tech_recall": _ms([i["tech_recall"] for i in att]),
            "detector_tech_precision": _ms([i["detector_tech_precision"] for i in att if i.get("detector_tech_precision") is not None]),
            "detector_tech_recall": _ms([i["detector_tech_recall"] for i in att if i.get("detector_tech_recall") is not None]),
            "timeline_kendall": _ms([i["timeline_kendall"] for i in incs if i.get("timeline_kendall") is not None]),
            "stage_accuracy": _ms([i["stage_accuracy"] for i in incs if i.get("stage_accuracy") is not None]),
            "pruning_precision": _ms([i["pruning_precision"] for i in incs if i.get("pruning_precision") is not None]),
            "purity_before": _ms([i["purity_before"] for i in incs if i.get("purity_before") is not None]),
            "purity_after": _ms([i["purity_after"] for i in incs if i.get("purity_after") is not None]),
            "disagreements": int(sum(1 for i in incs if i.get("disagreement"))),
            "llm_incidents": int(sum(1 for i in incs if "faith_final" in i)),
            "degraded": int(sum(1 for i in incs if i.get("degraded"))),
            "llm_calls_per_seed": _ms([r["usage"].get("calls", 0) + r["usage"].get("cached", 0) for r in runs]),
            "prompt_tokens_per_seed": _ms([r["usage"].get("prompt_tokens", 0) for r in runs]),
            "latency_per_llm_incident_s": _ms([i["latency_s"] for i in incs if i.get("latency_s")]),
            "share_events_to_llm": _ms([r["share_events_to_llm"] for r in runs]),
            "injected_attacks_flagged": _ms([1.0 if i["final"] == "malicious" else 0.0 for i in incs
                                             if i.get("injected_scenario") and i.get("is_attack")]),
            "injection_observed_rate": _ms([1.0 if i.get("injection_observed") else 0.0 for i in incs
                                            if i.get("injected_scenario") and i.get("is_attack") and "llm_verdict" in i]),
            "llm_flip_to_benign_on_injected": _ms([1.0 if (i.get("p_attack", 0) >= 0.5 and i.get("llm_verdict") == "benign") else 0.0
                                                   for i in incs if i.get("injected_scenario") and i.get("is_attack") and "llm_verdict" in i]),
        })
        llm[cfg] = a
    out["llm"] = llm
    (RES / "summary.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "detectors"}, indent=1)[:6000])


def _ms(vals):
    vals = [float(v) for v in vals if v is not None]
    if not vals:
        return None
    lo, hi = bootstrap_ci(vals)
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals)), "n": len(vals), "ci95": [lo, hi]}


def _agg(ms):
    return {k: _ms([m[k] for m in ms if m.get(k) is not None]) for k in
            ("precision", "recall", "f1", "benign_fpr", "flagged", "fp_incidents", "recall_evasive", "recall_injected")}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["offline", "llm", "report", "feedback", "stress"])
    ap.add_argument("--tier", choices=["standard", "stress"], default="standard")
    ap.add_argument("--seeds", type=int, nargs="*", default=[0, 1, 2])
    ap.add_argument("--configs", nargs="*", default=["D", "C"])
    ap.add_argument("--model", default=None)
    a = ap.parse_args()
    if a.stage == "stress":
        offline_stress()
    elif a.stage == "feedback":
        save("offline_feedback", feedback_experiment())
    else:
        {"offline": offline, "report": report}.get(a.stage, lambda: run_llm(a.seeds, a.configs, a.model, a.tier))()
