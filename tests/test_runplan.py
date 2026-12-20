"""Run-plan generation from a composed scenario (pure logic; no attack execution)."""
from mathreat.runplan import STAGE_ORDER, build_runplan, runplan_markdown
from mathreat.scenarios import ScenarioConfig, generate, scenario_truth


def _plan(seed=0, n_attacks=4, n_benign=3):
    scen = scenario_truth(generate(ScenarioConfig(seed=seed, n_attacks=n_attacks, n_benign=n_benign, n_background=50)))
    return build_runplan(scen, seed=seed), scen


def test_runplan_covers_every_attack_and_only_attacks():
    plan, scen = _plan()
    attack_ids = {s for s, v in scen.items() if v["is_attack"]}
    assert {a["scenario_id"] for a in plan["attacks"]} == attack_ids
    assert plan["n_attacks"] == len(attack_ids)
    assert {b["scenario_id"] for b in plan["look_alikes"]}.isdisjoint(attack_ids)


def test_stages_are_kill_chain_ordered_with_techniques():
    plan, _ = _plan()
    order = {s: i for i, s in enumerate(STAGE_ORDER)}
    for a in plan["attacks"]:
        idxs = [order[s["stage"]] for s in a["stages"]]
        assert idxs == sorted(idxs)                       # stages in kill-chain order
        for s in a["stages"]:
            assert s["techniques"] and all(t["id"].startswith("T") for t in s["techniques"])
            assert s["framework"]


def test_markdown_is_documentation_without_commands():
    plan, _ = _plan()
    md = runplan_markdown(plan)
    assert "runs nothing" in md and "no attack commands" in md
    # a checklist a human follows; it must not carry executable attack command syntax
    for forbidden in ("Invoke-AtomicTest", "vssadmin", "msiexec", "nmap ", "rsync ", "powershell -"):
        assert forbidden not in md
    assert md.count("- [ ]") >= plan["n_attacks"]         # at least one checkbox per attack


def test_injected_and_evasive_flags_surface():
    # high injection/evasion probability so at least one attack carries each tag
    scen = scenario_truth(generate(ScenarioConfig(seed=1, n_attacks=4, n_benign=2, n_background=50,
                                                  p_injected=1.0, p_evasive=1.0)))
    plan = build_runplan(scen, seed=1)
    assert all(a["injected"] and a["evasive"] for a in plan["attacks"])
    assert "prompt-injected" in runplan_markdown(plan)
