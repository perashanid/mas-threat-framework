from mathreat.scenarios import generate, scenario_truth
from mathreat.schema import GROUND_TRUTH_FIELDS


def test_deterministic():
    assert [e.event_id for e in generate(3)] == [e.event_id for e in generate(3)]


def test_attacks_are_cross_modal_and_benign_never_attack():
    ev = generate(0)
    scen = scenario_truth(ev)
    for sid, s in scen.items():
        mods = {e.modality for e in ev if e.scenario_id == sid and e.is_malicious}
        if s["is_attack"]:
            assert len(mods) >= 3, (sid, mods)
            assert s["techniques"] and s["stages"]
        else:
            assert s["kind"] == "phish_reported" or not mods


def test_real_records_embedded_and_labels_hidden():
    ev = generate(0)
    flows = [e for e in ev if e.event_type == "flow"]
    assert flows and all(e.features and "Flow Duration" in e.features for e in flows)
    files = [e for e in ev if e.modality == "file"]
    assert files and all(e.details["sha256"] and e.features for e in files)
    pub = ev[0].public()
    assert not set(GROUND_TRUTH_FIELDS) & set(pub)
