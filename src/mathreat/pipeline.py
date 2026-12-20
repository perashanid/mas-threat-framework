"""Config D: the full multi-agent pipeline, orchestrated with LangGraph.

Outer graph (whole event batch):
    detect -> correlate -> coordinate -> END
Per-incident graph (every incident the coordinator does not dismiss):
    investigate -> explain -> validate --(failed & retries left)--> explain
                                       \\-> respond -> END
Final verdict policy (disagreement resolution between coordinator and LLM):
  * the investigation agent's verdict is used when its confidence >= LLM_TRUST;
  * otherwise the coordinator's fused probability decides (p >= 0.5);
  * every disagreement is recorded in the ledger and shown to the analyst.
Graceful degradation: if an LLM step fails, the incident keeps the coordinator
verdict and is marked 'degraded'.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from .agents import Tools, explain, investigate, plan_response, validate
from .coordinator import Coordinator
from .correlation import correlate
from .detectors import run_all
from .llm import LLM, LLMError
from .scenarios import USERS
from .security import Pseudonymizer

LLM_TRUST = 0.6


@dataclass
class PipelineConfig:
    window_h: float = 2.0
    triage_min_p: float = 0.15          # cheap filter: incidents below this never reach the LLM
    use_correlation: bool = True        # ablation: False -> group by single primary entity only
    use_coordinator: bool = True        # ablation: False -> every incident goes to the LLM, no fusion context
    use_validator: bool = True          # ablation: False -> no citation validation / repair
    defended: bool = True               # ablation: False -> no sanitising, wrapping, warnings or rules
    use_llm: bool = True                # False -> D0 (detectors + correlation + coordinator only)
    max_repairs: int = 1
    max_tool_calls: int = 3
    pseudonymize: bool = True
    label: str = "D"


class BatchState(TypedDict, total=False):
    pub: list
    by_id: dict
    findings: list
    incidents: list
    decisions: dict


class IncState(TypedDict, total=False):
    inc: dict
    coord: dict
    inv: dict
    report: dict
    validation: dict
    validation_first: dict
    repairs: int
    actions: list
    error: str


@dataclass
class Pipeline:
    coordinator: Coordinator
    llm: LLM | None = None
    cfg: PipelineConfig = field(default_factory=PipelineConfig)
    ledger: Any = None
    run_id: str = "run"

    # ------------------------------------------------------------ outer graph
    def _detect(self, s: BatchState):
        f = run_all(s["pub"])
        self._log("", "detectors", "findings", {"n": len(f), "alerts": sum(x.is_alert for x in f)})
        return {"findings": f}

    def _correlate(self, s: BatchState):
        dns = [p for p in s["pub"] if p["event_type"] == "dns_query"]
        if self.cfg.use_correlation:
            inc = correlate(s["findings"], s["by_id"], timedelta(hours=self.cfg.window_h), bridge_events=dns)
        else:
            inc = _group_by_primary_entity(s["findings"], s["by_id"])
        for i in inc:
            self._log(i["incident_id"], "correlation", "incident", {"events": i["event_ids"], "entities": i["entities"]})
        return {"incidents": inc}

    def _coordinate(self, s: BatchState):
        dec = {}
        for inc in s["incidents"]:
            d = self.coordinator.decide(inc, s["by_id"])
            dec[inc["incident_id"]] = d
            self._log(inc["incident_id"], "coordinator", "decision",
                      {k: d[k] for k in ("p_attack", "band", "agent_contributions", "conflicts")})
        return {"decisions": dec}

    def batch_graph(self):
        g = StateGraph(BatchState)
        g.add_node("detect", self._detect)
        g.add_node("correlate", self._correlate)
        g.add_node("coordinate", self._coordinate)
        g.set_entry_point("detect")
        g.add_edge("detect", "correlate")
        g.add_edge("correlate", "coordinate")
        g.add_edge("coordinate", END)
        return g.compile()

    # --------------------------------------------------------- incident graph
    def incident_graph(self, by_id, tools, pseudo):
        cfg, llm = self.cfg, self.llm

        def _investigate(s: IncState):
            coord = s["coord"] if cfg.use_coordinator else {"p_attack": None, "band": "n/a", "agent_contributions": {},
                                                             "contributions": [], "conflicts": []}
            inv = investigate(llm, s["inc"], coord, by_id, tools, run_id=self.run_id, defended=cfg.defended,
                              max_tool_calls=cfg.max_tool_calls, pseudo=pseudo)
            return {"inv": inv, "repairs": 0}

        def _explain(s: IncState):
            scope = set(s["inc"]["event_ids"]) | tools.retrieved
            fb = None
            if s.get("validation") and not s["validation"]["passed"]:
                fb = [c for c in s["validation"]["claims"] if not c["supported"]]
            rep = explain(llm, s["inc"], s["coord"], s["inv"], by_id, sorted(scope, key=lambda i: by_id[i]["ts"]),
                          run_id=self.run_id, defended=cfg.defended, feedback=fb, pseudo=pseudo)
            return {"report": rep, "repairs": s.get("repairs", 0) + (1 if fb else 0)}

        def _validate(s: IncState):
            scope = set(s["inc"]["event_ids"]) | tools.retrieved
            v = validate(s["report"], s["inv"], by_id, scope)
            self._log(s["inc"]["incident_id"], "validator", "validation",
                      {k: v[k] for k in ("n_claims", "n_supported", "faithfulness", "passed")} |
                      {"failed": [c for c in v["claims"] if not c["supported"]]})
            return {"validation": v, "validation_first": s.get("validation_first") or v}

        def _route(s: IncState):
            if cfg.use_validator and not s["validation"]["passed"] and s.get("repairs", 0) < cfg.max_repairs:
                return "explain"
            return "respond"

        def _respond(s: IncState):
            acts = plan_response(llm, s["inc"], s["report"], run_id=self.run_id, defended=cfg.defended, pseudo=pseudo)
            self._log(s["inc"]["incident_id"], "response_planner", "plan", {"actions": acts})
            return {"actions": acts}

        g = StateGraph(IncState)
        for n, f in (("investigate", _investigate), ("explain", _explain), ("validate", _validate), ("respond", _respond)):
            g.add_node(n, f)
        g.set_entry_point("investigate")
        g.add_edge("investigate", "explain")
        g.add_edge("explain", "validate")
        g.add_conditional_edges("validate", _route, {"explain": "explain", "respond": "respond"})
        g.add_edge("respond", END)
        return g.compile()

    # ------------------------------------------------------------------ run
    def run(self, pub: list[dict]) -> dict:
        t0 = time.time()
        by_id = {p["event_id"]: p for p in pub}
        state = self.batch_graph().invoke({"pub": pub, "by_id": by_id})
        findings, incidents, decisions = state["findings"], state["incidents"], state["decisions"]
        fmap = {f.event_id: f for f in findings}
        tools = Tools(pub, fmap, self.cfg.defended)
        pseudo = Pseudonymizer(USERS) if self.cfg.pseudonymize else None
        results = []
        n_llm_events = set()
        for inc in incidents:
            d = decisions[inc["incident_id"]]
            r = {"incident": inc, "coord": d, "final_verdict": "malicious" if d["p_attack"] >= 0.5 else "benign",
                 "final_confidence": d["p_attack"], "decided_by": "coordinator", "llm": None}
            reaches_llm = self.cfg.use_llm and (not self.cfg.use_coordinator or d["p_attack"] >= self.cfg.triage_min_p)
            if reaches_llm:
                tools.retrieved = set()
                t1 = self.llm.usage.latency_s
                try:
                    out = self.incident_graph(by_id, tools, pseudo).invoke({"inc": inc, "coord": d})
                    inv, rep = out["inv"], out["report"]
                    n_llm_events |= set(inc["event_ids"]) | tools.retrieved
                    conf = float(inv.get("confidence", 0) or 0)
                    verdict = inv.get("verdict", "benign")
                    coord_verdict = "malicious" if d["p_attack"] >= 0.5 else "benign"
                    if conf >= LLM_TRUST or not self.cfg.use_coordinator:
                        r.update(final_verdict=verdict, final_confidence=conf, decided_by="investigation")
                    disagreement = verdict != coord_verdict
                    r["llm"] = {"investigation": inv, "report": rep, "validation": out["validation"],
                                "validation_first": out["validation_first"], "repairs": out.get("repairs", 0),
                                "actions": out.get("actions", []), "retrieved": sorted(tools.retrieved),
                                "disagreement": disagreement, "latency_s": self.llm.usage.latency_s - t1}
                    if disagreement:
                        self._log(inc["incident_id"], "coordinator", "disagreement",
                                  {"coordinator": coord_verdict, "p_attack": d["p_attack"], "investigation": verdict,
                                   "llm_confidence": conf, "resolved_as": r["final_verdict"], "by": r["decided_by"],
                                   "reason": inv.get("disagreement_reason")})
                except (LLMError, KeyError, TypeError, ValueError) as e:
                    r["degraded"] = str(e)[:300]
                    self._log(inc["incident_id"], "pipeline", "degraded", {"error": str(e)[:300]})
            results.append(r)
        return {"findings": findings, "incidents": results, "elapsed_s": time.time() - t0,
                "share_events_to_llm": len(n_llm_events) / len(pub) if pub else 0.0,
                "usage": vars(self.llm.usage).copy() if self.llm else {}}

    def _log(self, incident, agent, action, payload):
        if self.ledger is not None:
            self.ledger.log(run_id=self.run_id, incident=incident, agent=agent, action=action, payload=payload)


def _group_by_primary_entity(findings, by_id, window_h=4):
    """Ablation 'no correlation agent': one primary entity per group, fixed windows."""
    from datetime import datetime
    groups = {}
    for f in findings:
        if f.score < 0.5:
            continue
        e = by_id[f.event_id]
        key = (e.get("user") or e.get("host") or e.get("src_ip"),
               int(datetime.fromisoformat(e["ts"]).timestamp() // (window_h * 3600)))
        groups.setdefault(key, []).append(f)
    out = []
    for n, fs in enumerate(groups.values()):
        ids = sorted({f.event_id for f in fs}, key=lambda i: by_id[i]["ts"])
        ents = sorted({f"{k}:{by_id[i][k]}" for i in ids for k in ("user", "host", "src_ip", "dst_ip") if by_id[i].get(k)})
        out.append({"incident_id": f"GRP-{n:03d}", "findings": fs, "event_ids": ids, "entities": ents,
                    "start": by_id[ids[0]]["ts"], "end": by_id[ids[-1]]["ts"]})
    return out
