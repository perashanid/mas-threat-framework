"""Metrics and non-LLM configurations (A, B, D-without-LLM).

Unit of evaluation: the *scenario*. Each attack chain and each benign
look-alike is one scenario; background traffic is not a scenario.
See scenario_metrics for the exact detection / precision rules.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta

import numpy as np

from .correlation import correlate, entities
from .coordinator import Coordinator, incident_features
from .detectors import ALERT_THRESHOLD, run_all
from .scenarios import generate, scenario_truth


# ------------------------------------------------------------------ helpers
def prepare(seed):
    """seed: int or ScenarioConfig."""
    ev = generate(seed)
    pub = [e.public() for e in ev]
    by_id = {p["event_id"]: p for p in pub}
    truth = {e.event_id: e for e in ev}
    return ev, pub, by_id, truth, scenario_truth(ev)


def match(event_ids, truth) -> tuple[str | None, float]:
    sids = Counter(truth[i].scenario_id for i in event_ids if truth[i].scenario_kind != "background")
    if not sids:
        return None, 0.0
    sid, n = sids.most_common(1)[0]
    return sid, n / len(event_ids)


TP_SHARE = 0.5     # a flagged incident is a true positive if >= 50% of its events are malicious attack events
MIN_STAGES = 2     # an attack is detected if flagged incidents surface its evidence from >= 2 kill-chain stages


def _is_attack_event(i, truth, scen):
    t = truth[i]
    return t.is_malicious and t.scenario_id in scen and scen[t.scenario_id]["is_attack"]


def attack_scenarios_in(event_ids, truth, scen) -> list[str]:
    """Attack scenarios whose malicious evidence from >= MIN_STAGES stages is inside these events
    (an incident may cover a merged campaign of several attacks)."""
    stages = defaultdict(set)
    for i in event_ids:
        if _is_attack_event(i, truth, scen):
            stages[truth[i].scenario_id].add(truth[i].stage)
    return [s for s, st in stages.items() if len(st) >= min(MIN_STAGES, len(set(scen[s]["stages"])))]


def scenario_metrics(flagged: list[list[str]], truth, scen) -> dict:
    """flagged: list of event-id lists, one per incident the system raised as an attack.

    * incident precision: a flagged incident is a TP if >= TP_SHARE of its events are malicious attack events;
      otherwise an FP, attributed to the benign look-alike owning most of it (benign FPR).
    * scenario recall: an attack counts as detected if the flagged incidents together contain its malicious
      evidence from >= MIN_STAGES distinct kill-chain stages. The same rule applies to every configuration;
      how well a system *links* that evidence is measured separately (precision, alert volume, purity, ARI).
    """
    attacks = {s for s, v in scen.items() if v["is_attack"]}
    benign = {s for s, v in scen.items() if not v["is_attack"]}
    tp_inc, fp_inc, fp_scen = 0, 0, set()
    for ids in flagged:
        if ids and sum(_is_attack_event(i, truth, scen) for i in ids) / len(ids) >= TP_SHARE:
            tp_inc += 1
        else:
            fp_inc += 1
            sid, _ = match(ids, truth) if ids else (None, 0)
            if sid in benign:
                fp_scen.add(sid)
    detected = set(attack_scenarios_in([i for ids in flagged for i in ids], truth, scen))
    prec = tp_inc / (tp_inc + fp_inc) if flagged else 0.0
    rec = len(detected) / len(attacks) if attacks else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"flagged": len(flagged), "tp_incidents": tp_inc, "fp_incidents": fp_inc, "precision": prec,
            "recall": rec, "f1": f1, "benign_fpr": len(fp_scen) / len(benign) if benign else 0.0,
            "detected": sorted(detected), "missed": sorted(attacks - detected), "fp_scenarios": sorted(fp_scen),
            "recall_evasive": _sub_recall(detected, scen, "evasive"), "recall_injected": _sub_recall(detected, scen, "injected")}


def _sub_recall(detected, scen, key):
    s = [k for k, v in scen.items() if v["is_attack"] and v[key]]
    return len(set(s) & detected) / len(s) if s else None


def correlation_metrics(incidents, truth, scen) -> dict:
    """Purity / completeness / ARI of grouping, computed on alerted events of non-background scenarios."""
    from sklearn.metrics import adjusted_rand_score
    pred, gold = [], []
    for k, inc in enumerate(incidents):
        for i in inc["event_ids"]:
            if truth[i].scenario_kind != "background":
                pred.append(k); gold.append(truth[i].scenario_id)
    purity = []
    for inc in incidents:
        sid, frac = match(inc["event_ids"], truth)
        if sid and scen[sid]["is_attack"]:
            purity.append(frac)
    comp = []
    for sid, v in scen.items():
        if not v["is_attack"]:
            continue
        alerted = {i for inc in incidents for i in inc["event_ids"] if truth[i].scenario_id == sid}
        if alerted:
            best = max(sum(truth[i].scenario_id == sid for i in inc["event_ids"]) for inc in incidents)
            comp.append(best / len(alerted))
    return {"purity": float(np.mean(purity)) if purity else 0.0,
            "completeness": float(np.mean(comp)) if comp else 0.0,
            "ari": float(adjusted_rand_score(gold, pred)) if gold else 0.0}


# ---------------------------------------------------------------- configs
def config_a(findings):
    """Single-modality detectors: every alert is shown to the analyst on its own."""
    return [[f.event_id] for f in findings if f.score >= ALERT_THRESHOLD]


def config_b(findings, by_id, tau: float = 0.9, window=timedelta(hours=4)):
    """SIEM-style score fusion: group alerts by ONE primary entity (user, else host)
    in tumbling windows; noisy-OR of the best score per agent; flag if >= tau."""
    groups = defaultdict(list)
    for f in findings:
        if f.score < ALERT_THRESHOLD:
            continue
        e = by_id[f.event_id]
        key = e.get("user") or e.get("host") or e.get("src_ip")
        t = datetime.fromisoformat(e["ts"])
        bucket = int(t.timestamp() // window.total_seconds())
        groups[(key, bucket)].append(f)
    out = []
    for fs in groups.values():
        best = {}
        for f in fs:
            best[f.agent] = max(best.get(f.agent, 0), f.score)
        fused = 1 - np.prod([1 - s for s in best.values()])
        n_agents = len(best)
        if fused >= tau and n_agents >= 2:
            out.append([f.event_id for f in fs])
    return out


def detect_and_correlate(seed, window_h: float = 2.0, hub_frac: float = 0.25):
    ev, pub, by_id, truth, scen = prepare(seed)
    findings = run_all(pub)
    dns = [p for p in pub if p["event_type"] == "dns_query"]
    incidents = correlate(findings, by_id, timedelta(hours=window_h), hub_frac, bridge_events=dns)
    return {"events": ev, "pub": pub, "by_id": by_id, "truth": truth, "scen": scen,
            "findings": findings, "incidents": incidents}


def incident_label(inc, truth, scen) -> int:
    ids = inc["event_ids"]
    return int(bool(ids) and sum(_is_attack_event(i, truth, scen) for i in ids) / len(ids) >= TP_SHARE)


def calibrate(seeds=range(100, 105), window_h: float = 2.0):
    """Fit the coordinator's fusion model on calibration seeds (disjoint from test seeds)."""
    X, y = [], []
    for s in seeds:
        r = detect_and_correlate(s, window_h)
        for inc in r["incidents"]:
            X.append(incident_features(inc, r["by_id"]))
            y.append(incident_label(inc, r["truth"], r["scen"]))
    return Coordinator.fit(X, y), X, y


def tune_b(seeds=range(100, 105)):
    best = (0, 0.9)
    for tau in (0.6, 0.7, 0.8, 0.9, 0.95, 0.99):
        f1 = np.mean([scenario_metrics(config_b(r["findings"], r["by_id"], tau), r["truth"], r["scen"])["f1"]
                      for r in (detect_and_correlate(s) for s in seeds)])
        best = max(best, (f1, tau))
    return best[1]


def summarize(rows: list[dict], keys) -> dict:
    out = {}
    for k in keys:
        vals = [r[k] for r in rows if r.get(k) is not None]
        if vals:
            out[k] = (float(np.mean(vals)), float(np.std(vals)), len(vals))
    return out


def bootstrap_ci(values, n=2000, alpha=0.05, seed=0):
    rng = np.random.default_rng(seed)
    v = np.asarray(values, dtype=float)
    if len(v) == 0:
        return (float("nan"), float("nan"))
    means = rng.choice(v, size=(n, len(v)), replace=True).mean(1)
    return float(np.quantile(means, alpha / 2)), float(np.quantile(means, 1 - alpha / 2))
