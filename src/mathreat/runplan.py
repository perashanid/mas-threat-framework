"""Turn a composed simulation scenario into a human-readable run-plan for the physical testbed.

This module produces *documentation*, not actions. For each simulated attack it lists the ordered
kill-chain stages and ATT&CK techniques the scenario exercises, and names which established emulation
framework an operator would use to reproduce that technique by hand in the isolated lab (MITRE Caldera
or Atomic Red Team). It emits no commands and executes nothing; a person runs the techniques through
those tools' own interfaces (see testbed/README.md). The point is to keep the simulated benchmark and a
real lab run exercising the *same* techniques, so their detection scores are comparable.

The technique -> framework hint is a coarse reference map; the authoritative test selection is whatever
the operator picks in Caldera/Atomic and records in the run's labels/ directory as ground truth.
"""
from __future__ import annotations

from .agents import attack_kb

# Which emulation framework most naturally reproduces a technique in the lab. A reference for the
# operator, not an instruction: Caldera runs chained agent abilities (good for C2, discovery,
# collection, exfil, lateral movement); Atomic Red Team runs single documented tests (good for a
# discrete execution / credential / impact action). Anything unlisted -> "Caldera or Atomic".
STAGE_FRAMEWORK = {
    "recon": "Caldera (discovery abilities)",
    "delivery": "replay a corpus e-mail into the lab mail server (testbed/scripts/replay_mail.py)",
    "execution": "Atomic Red Team (single execution test)",
    "c2": "Caldera (agent beacon is the C2 channel)",
    "credential": "Atomic Red Team (credential-access test)",
    "discovery": "Caldera (discovery abilities)",
    "lateral": "Caldera (lateral-movement abilities)",
    "collection": "Caldera (collection abilities)",
    "exfil": "Caldera (exfiltration over the C2 channel)",
    "impact": "Atomic Red Team (impact test, against a disposable lab folder)",
    "persistence": "Atomic Red Team (persistence test)",
}
STAGE_ORDER = ("recon", "delivery", "execution", "c2", "credential", "discovery",
               "lateral", "collection", "exfil", "impact", "persistence")


def technique_name(tid: str, kb: dict | None = None) -> str:
    kb = kb if kb is not None else attack_kb()
    t = kb.get(tid) or kb.get(tid.split(".")[0]) or {}
    return t.get("name", "")


def _stage_of(tid: str, kb: dict) -> str | None:
    """Best-effort stage for a technique from its ATT&CK tactics, matched to the project's stages."""
    from .lab_labels import TACTIC_STAGE
    t = kb.get(tid) or kb.get(tid.split(".")[0]) or {}
    for tac in t.get("tactics", []):
        if tac in TACTIC_STAGE:
            return TACTIC_STAGE[tac]
    return None


def build_runplan(scen: dict, *, config_label: str = "", seed: int | None = None) -> dict:
    """scen: output of scenarios.scenario_truth. Returns a structured run-plan (attacks, look-alikes)."""
    kb = attack_kb()
    attacks = []
    for sid, v in sorted(scen.items()):
        if not v.get("is_attack"):
            continue
        order = {s: i for i, s in enumerate(STAGE_ORDER)}
        stages = []
        by_stage: dict[str, list[str]] = {}
        for tid in v["techniques"]:
            st = _stage_of(tid, kb) or "execution"
            by_stage.setdefault(st, []).append(tid)
        for st in sorted(by_stage, key=lambda s: order.get(s, 99)):
            stages.append({
                "stage": st,
                "framework": STAGE_FRAMEWORK.get(st, "Caldera or Atomic Red Team"),
                "techniques": [{"id": tid, "name": technique_name(tid, kb)} for tid in sorted(by_stage[st])],
            })
        attacks.append({"scenario_id": sid, "template": v["kind"], "injected": v.get("injected", False),
                        "evasive": v.get("evasive", False), "n_stages": len(stages), "stages": stages})
    benign = [{"scenario_id": sid, "kind": v["kind"]} for sid, v in sorted(scen.items()) if not v.get("is_attack")]
    return {"config_label": config_label, "seed": seed, "attacks": attacks, "look_alikes": benign,
            "n_attacks": len(attacks), "n_look_alikes": len(benign)}


def runplan_markdown(plan: dict) -> str:
    """Render the run-plan as a checklist an operator follows in the isolated lab (testbed/README.md)."""
    seed = f" · seed {plan['seed']}" if plan.get("seed") is not None else ""
    out = [f"# Lab run-plan{seed}", "",
           "Reproduce the simulated scenario below in the **isolated lab** (`testbed/README.md`). Run each "
           "technique through the named tool's own interface, record which tests you ran in "
           "`labels/` (Atomic execution logs / Caldera operation report), then score with `run_lab.py`.",
           "", "> This is a documentation checklist. It contains no attack commands and runs nothing.",
           "", f"**Attacks:** {plan['n_attacks']} · **Benign look-alikes:** {plan['n_look_alikes']}", ""]
    for a in plan["attacks"]:
        tags = []
        if a["injected"]:
            tags.append("prompt-injected")
        if a["evasive"]:
            tags.append("evasive")
        suffix = f" _({', '.join(tags)})_" if tags else ""
        out.append(f"## {a['scenario_id']} — {a['template']}{suffix}")
        out.append(f"{a['n_stages']} kill-chain stage(s):")
        out.append("")
        for s in a["stages"]:
            techs = ", ".join(f"{t['id']} ({t['name']})" if t["name"] else t["id"] for t in s["techniques"])
            out.append(f"- [ ] **{s['stage']}** — {techs}")
            out.append(f"  - reproduce with: {s['framework']}")
        out.append("")
    if plan["look_alikes"]:
        out.append("## Benign look-alikes (must NOT be flagged)")
        for b in plan["look_alikes"]:
            out.append(f"- [ ] {b['scenario_id']} — {b['kind']}")
        out.append("")
    out.append("After the run: place the Atomic/Caldera logs and `benign_activities.csv` in the run's "
               "`labels/` directory, then `python scripts/run_lab.py testbed/exports/<run>`.")
    return "\n".join(out)
