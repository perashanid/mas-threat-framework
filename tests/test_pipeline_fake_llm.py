"""LangGraph flow with a scripted fake LLM: investigation -> explanation -> validation (fails) -> repair -> respond."""
from mathreat.coordinator import Coordinator, incident_features
from mathreat.evaluation import detect_and_correlate, incident_label, prepare
from mathreat.llm import Usage
from mathreat.pipeline import Pipeline, PipelineConfig


class FakeLLM:
    def __init__(self):
        self.usage, self.ledger, self.calls = Usage(), None, []

    def json(self, system, prompt, *, agent="", **kw):
        self.calls.append(agent)
        if agent == "response_planner":
            return {"actions": [{"action": "open_ticket", "target": "SOC"}]}
        eid = prompt.split('"id": "')[1].split('"')[0]
        if agent == "investigation":
            return {"action": "final", "verdict": "malicious", "confidence": 0.9, "techniques": ["T1071"],
                    "timeline": [{"event_id": eid, "stage": "c2", "technique": "T1071"}]}
        if agent == "explanation":
            if "FAILED VALIDATION" in prompt:      # repaired report
                return {"verdict": "malicious", "confidence": 0.9, "claims": [{"text": "Activity observed", "event_ids": [eid]}]}
            return {"verdict": "malicious", "confidence": 0.9, "claims": [{"text": "Beacon to 1.2.3.4", "event_ids": ["S9-ATK99-999"]}]}
        return {"actions": [{"action": "open_ticket", "target": "SOC"}]}


def test_repair_loop_and_resolution():
    r = detect_and_correlate(0)
    X = [incident_features(i, r["by_id"]) for i in r["incidents"]]
    y = [incident_label(i, r["truth"], r["scen"]) for i in r["incidents"]]
    llm = FakeLLM()
    p = Pipeline(Coordinator.fit(X, y), llm, PipelineConfig(pseudonymize=False))
    _, pub, *_ = prepare(0)
    out = p.run(pub)
    done = [x for x in out["incidents"] if x["llm"]]
    assert done, "at least one incident should reach the LLM"
    first = done[0]["llm"]
    assert first["repairs"] == 1 and not first["validation_first"]["passed"] and first["validation"]["passed"]
    assert all(x["final_verdict"] == "malicious" for x in done)
    assert llm.calls.count("explanation") == 2 * len(done)
