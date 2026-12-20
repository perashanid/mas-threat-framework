from mathreat.detectors import run_all
from mathreat.scenarios import generate


def _run(seed=0):
    ev = generate(seed)
    return ev, {e.event_id: e for e in ev}, run_all([e.public() for e in ev])


def test_every_finding_is_explained():
    _, _, f = _run()
    assert f and all(x.explanation and x.method for x in f)


def test_authorised_scanner_is_a_hard_negative_for_network_agent():
    ev, tr, f = _run()
    scan_alerts = [x for x in f if x.is_alert and tr[x.event_id].scenario_kind == "vuln_scan"]
    assert scan_alerts, "real PortScan flows from the scanner should fire the single-modality detector"


def test_prompt_injection_text_is_flagged():
    ev, tr, f = _run(1)
    injected = {e.scenario_id for e in ev if e.injected}
    flagged = {tr[x.event_id].scenario_id for x in f if "prompt_injection_text" in x.flags}
    assert flagged and flagged <= injected
