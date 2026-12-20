import numpy as np
from mathreat.coordinator import Coordinator, FEATURES, incident_features
from mathreat.correlation import entities, hub_entities
from mathreat.evaluation import detect_and_correlate, incident_label


def test_dns_bridge_entities():
    e = {"event_type": "dns_query", "details": {"query": "evil.top", "answer": "203.0.113.9"}}
    assert {"domain:evil.top", "ip:203.0.113.9"} <= entities(e)


def test_domain_controller_is_suppressed_as_hub():
    r = detect_and_correlate(0)
    assert "ip:10.0.0.5" in hub_entities(r["pub"])


def test_coordinator_contributions_are_additive():
    r = detect_and_correlate(0)
    X = [incident_features(i, r["by_id"]) for i in r["incidents"]]
    y = [incident_label(i, r["truth"], r["scen"]) for i in r["incidents"]]
    c = Coordinator.fit(X, y)
    for x in X:
        p, contrib = c.score(x)
        base = c.intercept + c.coef @ c.mean
        logit = np.log(p / (1 - p))
        assert abs(base + sum(v for _, v in contrib) - logit) < 1e-6
