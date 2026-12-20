"""Coordinator agent: explainable late fusion, conflict handling, feedback recalibration.

For each incident the coordinator builds a small, named feature vector from the
specialist findings (per-agent max score, kill-chain coverage, context signals),
scores it with a logistic-regression fusion model and reports each feature's
additive contribution to the log-odds -- i.e. *how much each agent contributed
to the verdict*. It also records conflicts between agents and decides whether
the incident is clear-cut or must go to the investigation agent.

The fusion model is fitted on calibration seeds that are disjoint from the test
seeds, and can be refitted with analyst feedback (human-in-the-loop).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

AGENTS = ("network", "email", "file", "host", "auth")
KILL_CHAIN = ["recon", "delivery", "credential", "execution", "persistence", "c2", "discovery",
              "lateral", "collection", "exfil", "impact"]
FEATURES = [f"max_{a}" for a in AGENTS] + [
    "n_stages", "n_agents_alerting", "kill_chain_order", "n_alerts_log", "external_ip",
    "injection_text", "context_mitigation"]
MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "coordinator.json"


def incident_features(inc: dict, events_by_id: dict) -> dict:
    fs = inc["findings"]
    x = {f"max_{a}": max([f.score for f in fs if f.agent == a], default=0.0) for a in AGENTS}
    stages = []
    for f in sorted(fs, key=lambda f: events_by_id[f.event_id]["ts"]):
        if f.stage and f.score >= 0.5 and (not stages or stages[-1] != f.stage):
            stages.append(f.stage)
    uniq = list(dict.fromkeys(stages))
    x["n_stages"] = float(len(uniq))
    x["n_agents_alerting"] = float(len({f.agent for f in fs if f.score >= 0.5}))
    # fraction of consecutive stage transitions that move forward in the kill chain
    pos = [KILL_CHAIN.index(s) for s in uniq if s in KILL_CHAIN]
    x["kill_chain_order"] = float(np.mean([b > a for a, b in zip(pos, pos[1:])])) if len(pos) > 1 else 0.0
    x["n_alerts_log"] = float(np.log1p(sum(f.score >= 0.5 for f in fs)))
    x["external_ip"] = float(any(e.startswith("ip:") and not e.startswith(("ip:10.", "ip:192.168.")) for e in inc["entities"]))
    x["injection_text"] = float(any("prompt_injection_text" in f.flags for f in fs))
    x["context_mitigation"] = float(sum(1 for f in fs for feat, c in f.explanation
                                        if feat.startswith(("context:", "rule:user_reported")) and c < 0))
    return x


def find_conflicts(inc: dict, events_by_id: dict) -> list[dict]:
    """Disagreements between specialist agents inside one incident."""
    fs, out = inc["findings"], []
    strong = [f for f in fs if f.score >= 0.8]
    mitig = [f for f in fs for feat, c in f.explanation if feat.startswith(("context:", "rule:user_reported")) and c < 0]
    if strong and mitig:
        out.append({"type": "detector_vs_context", "agents": sorted({f.agent for f in strong} | {m.agent for m in mitig}),
                    "detail": f"{len(strong)} high-confidence finding(s) but mitigating context on "
                              f"{', '.join(sorted({m.event_id for m in mitig}))}",
                    "events": sorted({f.event_id for f in strong} | {m.event_id for m in mitig})})
    # a file judged benign by the file agent but its execution judged suspicious by the host agent (or vice versa)
    files = {events_by_id[f.event_id]["details"].get("path", "").split("\\")[-1].lower(): f for f in fs if f.agent == "file"}
    for f in fs:
        if f.agent != "host":
            continue
        proc = events_by_id[f.event_id]["details"].get("process", "").lower()
        if proc in files and (files[proc].score >= 0.5) != (f.score >= 0.5):
            out.append({"type": "cross_agent", "agents": ["file", "host"],
                        "detail": f"file agent says {files[proc].label} ({files[proc].score:.2f}) for {proc}, "
                                  f"host agent scores its execution {f.score:.2f}",
                        "events": [files[proc].event_id, f.event_id]})
    # network ML vs network rule disagreement
    for f in fs:
        if f.agent == "network":
            ml = next((c for n, c in f.explanation if n.startswith("rule:periodic")), None)
            if ml is not None and f.label == "BENIGN":
                out.append({"type": "ml_vs_rule", "agents": ["network"], "events": [f.event_id],
                            "detail": "flow classifier says BENIGN but periodicity rule indicates beaconing"})
                break
    return out


@dataclass
class Coordinator:
    coef: np.ndarray
    intercept: float
    mean: np.ndarray
    low: float = 0.3
    high: float = 0.7

    @classmethod
    def fit(cls, X: list[dict], y: list[int], sample_weight=None, C: float = 1.0):
        from sklearn.linear_model import LogisticRegression
        A = np.array([[x[k] for k in FEATURES] for x in X])
        lr = LogisticRegression(C=C, class_weight="balanced", max_iter=5000).fit(A, y, sample_weight=sample_weight)
        return cls(lr.coef_[0], float(lr.intercept_[0]), A.mean(0))

    def score(self, x: dict) -> tuple[float, list]:
        v = np.array([x[k] for k in FEATURES])
        logit = float(self.intercept + self.coef @ v)
        p = 1 / (1 + np.exp(-logit))
        contrib = sorted(((k, float(c * (vi - m))) for k, c, vi, m in zip(FEATURES, self.coef, v, self.mean)),
                         key=lambda t: -abs(t[1]))
        return p, contrib

    def decide(self, inc: dict, events_by_id: dict) -> dict:
        x = incident_features(inc, events_by_id)
        p, contrib = self.score(x)
        band = "attack" if p >= self.high else "benign" if p <= self.low else "uncertain"
        per_agent = {a: round(sum(c for k, c in contrib if k == f"max_{a}"), 3) for a in AGENTS}
        return {"p_attack": round(p, 4), "band": band, "features": x, "contributions": contrib,
                "agent_contributions": per_agent, "conflicts": find_conflicts(inc, events_by_id)}

    def save(self, path=MODEL_PATH):
        path.write_text(json.dumps({"features": FEATURES, "coef": self.coef.tolist(), "intercept": self.intercept,
                                    "mean": self.mean.tolist(), "low": self.low, "high": self.high}, indent=1))

    @classmethod
    def load(cls, path=MODEL_PATH):
        d = json.loads(path.read_text())
        assert d["features"] == FEATURES, "coordinator feature set changed; re-run calibration"
        return cls(np.array(d["coef"]), d["intercept"], np.array(d["mean"]), d["low"], d["high"])

    def recalibrate(self, X_cal, y_cal, X_feedback, y_feedback, feedback_weight: float = 3.0):
        """Refit with analyst feedback up-weighted (human-in-the-loop)."""
        w = [1.0] * len(X_cal) + [feedback_weight] * len(X_feedback)
        new = Coordinator.fit(list(X_cal) + list(X_feedback), list(y_cal) + list(y_feedback), sample_weight=w)
        new.low, new.high = self.low, self.high
        return new
