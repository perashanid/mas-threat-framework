"""Scenario Lab — an interactive console to author an adversary scenario, run it through the
detection pipeline, inspect it end to end, and export a run-plan for the physical testbed.

    .venv/Scripts/streamlit run app/simulator.py

This console drives the project's own *simulation* (the semi-synthetic scenario generator: real
phishing / malware / flow records embedded in multi-stage attack timelines) through the detection
pipeline, and scores the result against ground truth with the same metrics as the benchmark. It also
renders a human-readable run-plan that maps the scenario to ATT&CK techniques for manual execution in
the isolated lab via Caldera / Atomic Red Team (testbed/README.md). It launches no attacks and runs
nothing outside this process.
"""
from __future__ import annotations

import pathlib
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import altair as alt
import pandas as pd
import streamlit as st

from mathreat.agents import render_event
from mathreat.coordinator import Coordinator
from mathreat.detectors import run_all
from mathreat.evaluation import attack_scenarios_in, correlation_metrics, scenario_metrics
from mathreat.pipeline import Pipeline, PipelineConfig
from mathreat.runplan import build_runplan, runplan_markdown
from mathreat.scenarios import ATTACKS, BENIGN, ScenarioConfig, generate, scenario_truth

st.set_page_config(page_title="XMA-SOC · Scenario Lab", layout="wide")
S = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK, INK2 = "#191919", "#666666"
MOD_COLOR = {"email": S[0], "host": S[1], "network": S[2], "auth": S[3], "file": S[4]}


@st.cache_data(show_spinner=False)
def _simulate(seed, n_attacks, n_benign, n_background, p_injected, p_evasive, benign_kinds):
    cfg = ScenarioConfig(seed=seed, n_attacks=n_attacks, n_benign=n_benign, n_background=n_background,
                         p_injected=p_injected, p_evasive=p_evasive, benign_kinds=benign_kinds or None)
    events = generate(cfg)
    pub = [e.public() for e in events]
    truth = {e.event_id: e for e in events}
    scen = scenario_truth(events)
    findings = run_all(pub)
    return pub, truth, scen, findings


@st.cache_resource(show_spinner=False)
def _coordinator():
    return Coordinator.load()


def _run_pipeline(pub, window_h, use_llm):
    llm = None
    if use_llm:
        from mathreat.llm import LLM
        llm = LLM()
    cfg = PipelineConfig(window_h=window_h, use_llm=use_llm, label="D" if use_llm else "D0")
    return Pipeline(_coordinator(), llm, cfg, run_id="scenario-lab").run(pub)


# --------------------------------------------------------------------------- sidebar
st.sidebar.title("Scenario Lab")
st.sidebar.caption("Author a scenario, run the detectors, inspect and score it, export a lab run-plan.")
seed = st.sidebar.number_input("Seed", 0, 9999, 0, help="Deterministic: the same seed reproduces the scenario exactly.")
n_attacks = st.sidebar.slider("Attack chains", 1, 10, 4)
n_benign = st.sidebar.slider("Benign look-alikes", 0, 16, 6, help="Hard negatives a weak detector mistakes for attacks.")
n_background = st.sidebar.select_slider("Background events", [100, 300, 500, 900], value=300)
p_injected = st.sidebar.slider("P(prompt-injected)", 0.0, 1.0, 0.34, 0.01,
                               help="Share of attacks carrying a prompt-injection payload in an e-mail/log.")
p_evasive = st.sidebar.slider("P(evasive)", 0.0, 1.0, 0.34, 0.01, help="Share of attacks using jitter / low-and-slow timing.")
benign_kinds = st.sidebar.multiselect("Restrict look-alike kinds", list(BENIGN), default=[])
window_h = st.sidebar.slider("Correlation window (hours)", 0.5, 8.0, 2.0, 0.5)
use_llm = st.sidebar.toggle("LLM investigation (config D)", value=False,
                            help="Off = D0 (detectors + correlation + coordinator). On needs GEMINI_API_KEY and makes live API calls.")
run = st.sidebar.button("Run scenario", type="primary", width="stretch")
st.sidebar.markdown("---")
st.sidebar.caption(f"Attack templates: {', '.join(ATTACKS)}")

# Auto-run with the current sidebar values on first load (and whenever Run is pressed), so the page
# is never blank. The scenario is deterministic, so "Run" with unchanged settings reproduces it.
if run or "params" not in st.session_state:
    st.session_state.params = dict(seed=seed, n_attacks=n_attacks, n_benign=n_benign, n_background=n_background,
                                   p_injected=p_injected, p_evasive=p_evasive,
                                   benign_kinds=tuple(benign_kinds), window_h=window_h, use_llm=use_llm)

p = st.session_state.params
try:
    pub, truth, scen, findings = _simulate(p["seed"], p["n_attacks"], p["n_benign"], p["n_background"],
                                           p["p_injected"], p["p_evasive"], p["benign_kinds"])
    with st.spinner("Running detection pipeline…"):
        out = _run_pipeline(pub, p["window_h"], p["use_llm"])
except Exception as e:                                           # LLM/key errors shouldn't crash the console
    st.error(f"Run failed: {e}")
    if p["use_llm"]:
        st.caption("If this is an API/key error, turn off LLM investigation to run config D0 offline.")
    st.stop()

incidents = out["incidents"]
flagged = [r["incident"]["event_ids"] for r in incidents if r["final_verdict"] == "malicious"]
flagged_union = {i for ids in flagged for i in ids}
sm = scenario_metrics(flagged, truth, scen)
cm = correlation_metrics([r["incident"] for r in incidents], truth, scen)
alerts = {f.event_id for f in findings if f.is_alert}
fmap = {f.event_id: f for f in findings}
detected_attacks = set(attack_scenarios_in(flagged_union, truth, scen))
attack_sids = [s for s, v in sorted(scen.items()) if v["is_attack"]]
cfg_label = "D (with LLM)" if p["use_llm"] else "D0 (offline)"

st.title("XMA-SOC · Scenario Lab")
st.caption(f"seed {p['seed']} · {p['n_attacks']} attacks · {p['n_benign']} look-alikes · {len(pub)} events · "
           f"config {cfg_label} · {p['window_h']} h window")

# headline banner: how many simulated attacks the system caught
caught = len(detected_attacks)
total = len(attack_sids)
(st.success if caught == total else st.warning)(
    f"**{caught} of {total} simulated attacks caught** · {len(flagged)} incidents flagged · "
    f"{sm['benign_fpr']:.0%} of benign look-alikes falsely flagged")

tab_walk, tab_over, tab_tl, tab_inc, tab_plan = st.tabs(
    ["Attack walkthrough", "Scorecard", "Timeline", "Incidents", "Lab run-plan"])

# --------------------------------------------------------------------- attack walkthrough
with tab_walk:
    st.caption("Each simulated attack as it unfolds, stage by stage. For every malicious step: the time, the "
               "ATT&CK technique, what happened, and whether a **detector fired** and the step landed in a "
               "**flagged incident**. This is the attack happening and being caught, end to end.")
    which = st.radio("Attack", attack_sids, horizontal=True,
                     format_func=lambda s: f"{s} · {scen[s]['kind']}" + (" ✓" if s in detected_attacks else " ✗"))
    v = scen[which]
    tags = [t for t, on in (("prompt-injected", v.get("injected")), ("evasive", v.get("evasive"))) if on]
    hdr = f"### {v['kind']}" + (f"  _({', '.join(tags)})_" if tags else "")
    st.markdown(hdr)
    if which in detected_attacks:
        st.success(f"**Caught** — its evidence surfaced in flagged incidents across ≥2 kill-chain stages.")
    else:
        st.error("**Missed** — flagged incidents did not cover ≥2 of its kill-chain stages.")
    mal = sorted((e for e in pub if truth[e["event_id"]].is_malicious and truth[e["event_id"]].scenario_id == which),
                 key=lambda e: e["ts"])
    rows = []
    for e in mal:
        t = truth[e["event_id"]]
        f = fmap.get(e["event_id"])
        rows.append({"time": t.ts[11:19], "stage": t.stage or "", "technique": t.technique or "",
                     "event": f"{e['modality']}/{e['event_type']}",
                     "detector fired": "🔴 " + f.agent if (f and f.is_alert) else "— ",
                     "in flagged incident": "✅" if e["event_id"] in flagged_union else "—",
                     "score": round(f.score, 2) if f else None})
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    n_steps = len(mal)
    n_alerted = sum(1 for e in mal if fmap.get(e["event_id"]) and fmap[e["event_id"]].is_alert)
    n_in_inc = sum(1 for e in mal if e["event_id"] in flagged_union)
    c = st.columns(3)
    c[0].metric("Malicious steps", n_steps)
    c[1].metric("Steps a detector caught", f"{n_alerted}/{n_steps}")
    c[2].metric("Steps in a flagged incident", f"{n_in_inc}/{n_steps}")
    st.caption("A single detector catching one step is not enough on its own — correlation links the caught "
               "steps into one incident, and the coordinator decides the incident is an attack. See the "
               "Incidents tab for that incident.")

# ------------------------------------------------------------------------- scorecard
with tab_over:
    c = st.columns(4)
    c[0].metric("Recall", f"{sm['recall']:.0%}", help="Attack chains detected (≥2 kill-chain stages flagged).")
    c[1].metric("Precision", f"{sm['precision']:.0%}", help="Flagged incidents that are real attacks.")
    c[2].metric("F1", f"{sm['f1']:.2f}")
    c[3].metric("Benign look-alike FPR", f"{sm['benign_fpr']:.0%}", delta_color="inverse")
    c = st.columns(4)
    c[0].metric("Attacks", f"{sum(v['is_attack'] for v in scen.values())}")
    c[1].metric("Incidents flagged", f"{len(flagged)}")
    c[2].metric("Correlation purity", f"{cm['purity']:.2f}", help="Share of a flagged incident belonging to one attack.")
    c[3].metric("Grouping ARI", f"{cm['ari']:.2f}", help="Agreement of incident grouping with ground truth.")
    if p["use_llm"] and out.get("usage"):
        u = out["usage"]
        st.caption(f"LLM: {u.get('calls', 0)} calls · {u.get('prompt_tokens', 0):,} prompt tokens · "
                   f"{out.get('share_events_to_llm', 0):.0%} of events reached the LLM")
    st.markdown("**Alerts by detector**")
    agent_counts = pd.Series([f.agent for f in findings if f.is_alert]).value_counts()
    if not agent_counts.empty:
        st.altair_chart(alt.Chart(agent_counts.rename_axis("agent").reset_index(name="alerts"))
                        .mark_bar(cornerRadiusEnd=3, color=S[0])
                        .encode(x=alt.X("alerts:Q"), y=alt.Y("agent:N", sort="-x"),
                                tooltip=["agent", "alerts"]).properties(height=160), width="stretch")
    st.caption("Metrics match the benchmark definitions (report §4.3): a chain counts as detected when flagged "
               "incidents surface its evidence from ≥2 stages; an incident is a true positive at ≥50% attack events.")

# -------------------------------------------------------------------------- timeline
with tab_tl:
    st.caption("Every simulated event over time. **Shape** = ground truth (malicious vs benign); **ring** = a "
               "detector alerted. The honest view: where attacks fire detectors and where look-alikes do too.")
    rows = []
    for e in pub:
        t = truth[e["event_id"]]
        rows.append({"time": pd.to_datetime(e["ts"]), "modality": e["modality"],
                     "truth": "attack" if t.is_malicious else ("look-alike" if t.scenario_kind != "background" else "background"),
                     "alerted": e["event_id"] in alerts, "event": e["event_type"],
                     "scenario": t.scenario_id, "technique": t.technique or ""})
    df = pd.DataFrame(rows)
    show = st.multiselect("Modalities", list(MOD_COLOR), default=list(MOD_COLOR))
    hide_bg = st.checkbox("Hide background noise", value=True)
    d = df[df.modality.isin(show)]
    if hide_bg:
        d = d[d.truth != "background"]
    base = alt.Chart(d).encode(
        x=alt.X("time:T", title=None),
        y=alt.Y("modality:N", title=None, sort=list(MOD_COLOR)),
        color=alt.Color("modality:N", scale=alt.Scale(domain=list(MOD_COLOR), range=list(MOD_COLOR.values())), legend=None),
        shape=alt.Shape("truth:N", scale=alt.Scale(domain=["attack", "look-alike", "background"],
                                                    range=["triangle-up", "diamond", "circle"]), title="ground truth"),
        tooltip=["time:T", "modality", "event", "truth", "scenario", "technique", "alerted"])
    pts = base.mark_point(size=90, filled=True, opacity=0.85)
    ringed = base.transform_filter(alt.datum.alerted).mark_point(size=230, filled=False, strokeWidth=1.6, color=INK)
    st.altair_chart((pts + ringed).properties(height=320).interactive(), width="stretch")
    a, b = st.columns(2)
    a.metric("Attack events alerted", f"{d[(d.truth=='attack')].alerted.mean():.0%}" if (d.truth=='attack').any() else "—")
    b.metric("Look-alike events alerted", f"{d[(d.truth=='look-alike')].alerted.mean():.0%}" if (d.truth=='look-alike').any() else "—")

# ------------------------------------------------------------------------- incidents
with tab_inc:
    if not incidents:
        st.info("No incidents were correlated.")
    order = sorted(incidents, key=lambda r: -r["coord"]["p_attack"])
    labels = [f"{r['incident']['incident_id']} · p={r['coord']['p_attack']:.2f} · {r['final_verdict']}" for r in order]
    pick = st.selectbox("Incident (sorted by attack probability)", range(len(order)), format_func=lambda i: labels[i])
    r = order[pick]
    inc, coord = r["incident"], r["coord"]
    truth_sids = pd.Series([truth[i].scenario_id for i in inc["event_ids"]]).value_counts()
    is_attack_inc = any(scen.get(s, {}).get("is_attack") for s in truth_sids.index)
    c = st.columns(4)
    c[0].metric("Verdict", r["final_verdict"], help=f"decided by {r['decided_by']}")
    c[1].metric("Attack probability", f"{coord['p_attack']:.2f}", help=f"band: {coord.get('band','')}")
    c[2].metric("Events", len(inc["event_ids"]))
    c[3].metric("Ground truth", "attack" if is_attack_inc else "benign/noise")
    st.markdown("**Entities linked:** " + ", ".join(f"`{e}`" for e in inc["entities"][:12]))
    if coord.get("agent_contributions"):
        contrib = pd.Series(coord["agent_contributions"]).rename_axis("agent").reset_index(name="contribution")
        st.markdown("**Per-agent contribution to the fused score**")
        st.altair_chart(alt.Chart(contrib).mark_bar(cornerRadiusEnd=3).encode(
            x=alt.X("contribution:Q"), y=alt.Y("agent:N", sort="-x"),
            color=alt.condition(alt.datum.contribution > 0, alt.value(S[2]), alt.value(S[7])),
            tooltip=["agent", "contribution"]).properties(height=150), width="stretch")
    if coord.get("conflicts"):
        st.markdown("**Conflicts flagged**")
        for cf in coord["conflicts"]:
            st.warning(f"**{cf.get('type', 'conflict')}** ({', '.join(cf.get('agents', []))}): {cf.get('detail', '')}"
                       if isinstance(cf, dict) else str(cf))
    if r.get("llm"):
        llm = r["llm"]
        st.markdown("### Investigation (LLM)")
        inv, rep_, val = llm.get("investigation", {}), llm.get("report", {}), llm.get("validation", {})
        if inv.get("summary"):
            st.write(inv["summary"])
        if val:
            st.caption(f"Validator: {val.get('n_supported', 0)}/{val.get('n_claims', 0)} claims grounded · "
                       f"faithfulness {val.get('faithfulness', 0):.2f} · repairs {llm.get('repairs', 0)}")
        for claim in (rep_.get("claims", []) if isinstance(rep_, dict) else []):
            text = claim.get("text", "") if isinstance(claim, dict) else str(claim)
            ok = claim.get("supported", True) if isinstance(claim, dict) else True
            st.markdown(("✅ " if ok else "⚠️ ") + text)
    with st.expander("Events in this incident"):
        by_id = {x["event_id"]: x for x in pub}
        for i in sorted(inc["event_ids"], key=lambda i: truth[i].ts):
            e = by_id[i]
            mark = "🔴" if i in alerts else "⚪"
            st.markdown(f"{mark} `{truth[i].ts[:19]}` **{e['modality']}/{e['event_type']}**"
                        + (f" · {truth[i].technique}" if truth[i].technique else ""))
            st.json(render_event(e), expanded=False)
    st.caption("Incident scenario make-up (ground truth, for inspection only — the agents never see it): "
               + ", ".join(f"{s}×{n}" for s, n in truth_sids.items()))

# -------------------------------------------------------------------------- run-plan
with tab_plan:
    st.caption("Reproduce this scenario in the **isolated lab** to test the detectors on real telemetry. "
               "This is a documentation checklist mapping each simulated attack to ATT&CK techniques and the "
               "tool to emulate it with — it launches nothing. See `testbed/README.md`.")
    plan = build_runplan(scen, config_label=cfg_label, seed=p["seed"])
    md = runplan_markdown(plan)
    st.download_button("Download run-plan (Markdown)", md, file_name=f"runplan_seed{p['seed']}.md",
                       width="stretch")
    st.markdown(md)
