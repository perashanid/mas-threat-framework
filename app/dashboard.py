"""Analyst dashboard.  Run:  .venv/Scripts/streamlit run app/dashboard.py

Reads experiment outputs (results/raw/<config>_s<seed>.json), regenerates the
seed's events and detector findings (deterministic), and the audit ledger.
Analyst decisions are written back to the ledger's feedback table and can be
used to recalibrate the coordinator (human-in-the-loop).
"""
from __future__ import annotations

import glob
import json
import pathlib
import sys
import warnings

warnings.filterwarnings("ignore")
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd
import streamlit as st

from mathreat.agents import attack_kb, render_event
from mathreat.coordinator import Coordinator, incident_features
from mathreat.ledger import Ledger
from mathreat.evaluation import detect_and_correlate

st.set_page_config(page_title="XMA-SOC · Incident Investigation", layout="wide")
RAW = ROOT / "results" / "raw"
LEDGER = Ledger(ROOT / "results" / "ledger.db")
KB = attack_kb()


@st.cache_data(show_spinner="Re-running detectors for this seed …")
def seed_context(seed: int):
    r = detect_and_correlate(seed)
    findings = {f.event_id: f.as_dict() for f in r["findings"]}
    return r["by_id"], findings


def runs():
    out = {}
    for p in sorted(glob.glob(str(RAW / "*_s*.json"))):
        name = pathlib.Path(p).stem
        if not name.startswith(("offline", "C")):
            out[name] = p
    return out


st.title("Explainable Multi-Agent Threat Investigation")
available = runs()
if not available:
    st.warning("No pipeline runs found. Run `python scripts/run_experiments.py llm --configs D` first.")
    st.stop()

with st.sidebar:
    run = st.selectbox("Run", list(available), index=list(available).index("D_s0") if "D_s0" in available else 0)
    data = json.loads(pathlib.Path(available[run]).read_text(encoding="utf-8"))
    seed = int(run.rsplit("_s", 1)[1])
    show = st.radio("Show incidents", ["malicious + investigated", "all"], index=0)
    st.caption("Ground-truth columns are shown for evaluation only; agents never see them.")
    gt = st.checkbox("Show ground truth", value=False)
    m = data["metrics"]
    st.metric("Scenario F1", f"{m['f1']:.2f}")
    st.metric("Precision / Recall", f"{m['precision']:.2f} / {m['recall']:.2f}")
    if data.get("faithfulness_final") is not None:
        st.metric("Explanation faithfulness", f"{data['faithfulness_final']:.0%}")
    st.metric("Ledger hash chain", "intact" if LEDGER.verify_chain() else "BROKEN")

by_id, findings = seed_context(seed)
incs = data["incidents"]
if show != "all":
    incs = [i for i in incs if i["final"] == "malicious" or "llm_verdict" in i]

queue = pd.DataFrame([{
    "incident": i["incident_id"], "verdict": i["final"], "decided_by": i["decided_by"],
    "p_attack (coordinator)": i["p_attack"], "LLM verdict": i.get("llm_verdict"), "LLM conf": i.get("llm_confidence"),
    "events": i["n_events"], "conflicts": len(i["conflicts"]), "disagreement": i.get("disagreement"),
    "faithfulness": i.get("faith_final"), **({"truth": i["matched"], "attack?": i["is_attack"]} if gt else {})}
    for i in incs])
st.subheader(f"Incident queue · {run}")
st.dataframe(queue, width="stretch", hide_index=True)
if not incs:
    st.stop()

sel = st.selectbox("Open incident", [i["incident_id"] for i in incs])
inc = next(i for i in incs if i["incident_id"] == sel)
rep = inc.get("report") or {}
st.markdown(f"### {rep.get('title', sel)}")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Final verdict", inc["final"].upper())
c2.metric("Coordinator P(attack)", f"{inc['p_attack']:.2f}", inc["band"])
c3.metric("Investigation", f"{inc.get('llm_verdict', '–')}", f"conf {inc.get('llm_confidence', '–')}")
c4.metric("Claims supported", f"{inc.get('faith_final', 0):.0%}" if "faith_final" in inc else "–")

tabs = st.tabs(["Report", "Timeline & ATT&CK", "Evidence & model explanations", "Agents & conflicts", "Response", "Audit trail", "Analyst decision"])

with tabs[0]:
    st.write(rep.get("summary", "_No LLM report (coordinator-only decision)._"))
    for c in (inc.get("validation") or {}).get("claims", []):
        icon = "✅" if c["supported"] else "❌"
        st.markdown(f"{icon} {c['text']}  \n<small>cites: {', '.join(c['event_ids']) or '—'}"
                    f"{' · ' + '; '.join(c['problems']) if c['problems'] else ''}</small>", unsafe_allow_html=True)
    if rep.get("agent_contributions"):
        st.markdown(f"**Which agents drove the verdict:** {rep['agent_contributions']}")
    if rep.get("disagreements"):
        st.markdown(f"**Disagreements:** {rep['disagreements']}")

with tabs[1]:
    tl = (inc.get("investigation") or {}).get("timeline", []) or []
    if tl:
        rows = []
        for t in tl:
            if not isinstance(t, dict):
                continue
            e = by_id.get(t.get("event_id"), {})
            tech = t.get("technique") or ""
            rows.append({"time": e.get("ts", "")[:19], "event": t.get("event_id"), "stage": t.get("stage"),
                         "technique": tech, "ATT&CK name": KB.get(tech, {}).get("name", "?"), "what": t.get("what")})
        st.dataframe(pd.DataFrame(rows).sort_values("time"), width="stretch", hide_index=True)
    events_inc = sorted({eid for c in (inc.get("validation") or {}).get("claims", []) for eid in c["event_ids"] if eid in by_id} |
                        {t.get("event_id") for t in tl if isinstance(t, dict) and t.get("event_id") in by_id})
    if events_inc:
        df = pd.DataFrame([{"ts": pd.to_datetime(by_id[i]["ts"]), "modality": by_id[i]["modality"], "event": i} for i in events_inc])
        st.scatter_chart(df, x="ts", y="modality", color="modality")

with tabs[2]:
    ids = sorted({i for i in findings if i in by_id and any(i == x for x in
                  [eid for c in (inc.get("validation") or {}).get("claims", []) for eid in c["event_ids"]] +
                  [t.get("event_id") for t in ((inc.get("investigation") or {}).get("timeline", []) or []) if isinstance(t, dict)])})
    if not ids:
        st.info("No detector findings cited for this incident.")
    for i in ids:
        f = findings[i]
        with st.expander(f"{i} · {f['agent']} · score {f['score']:.2f} · {f['label']} ({f['method']})"):
            st.json(render_event(by_id[i]), expanded=False)
            ex = pd.DataFrame(f["explanation"], columns=["feature", "contribution"])
            if not ex.empty:
                st.bar_chart(ex.set_index("feature"))
            if f["flags"]:
                st.error("Flags: " + ", ".join(f["flags"]))

with tabs[3]:
    ac = pd.DataFrame(list(inc["agent_contributions"].items()), columns=["agent", "log-odds contribution"])
    st.markdown("**Coordinator: each specialist agent's contribution to the fused verdict**")
    st.bar_chart(ac.set_index("agent"))
    for c in inc["conflicts"]:
        st.warning(f"**{c['type']}** ({', '.join(c['agents'])}): {c['detail']}")
    if inc.get("disagreement"):
        st.error(f"Coordinator and investigation agent disagree. Resolved as **{inc['final']}** by {inc['decided_by']}. "
                 f"Reason given: {(inc.get('investigation') or {}).get('disagreement_reason', '—')}")

with tabs[4]:
    for k, a in enumerate(inc.get("actions") or []):
        cols = st.columns([4, 1, 1])
        cols[0].markdown(f"**{a.get('action')}** → `{a.get('target')}` — {a.get('reason', '')}  \n<small>{a.get('status')} · {a.get('policy', '')}</small>", unsafe_allow_html=True)
        if a.get("status") == "pending_approval":
            if cols[1].button("Approve", key=f"ap{sel}{k}"):
                LEDGER.log(run_id=run, incident=sel, agent="analyst", action="approve_action", payload=a); st.success("logged")
            if cols[2].button("Reject", key=f"rj{sel}{k}"):
                LEDGER.log(run_id=run, incident=sel, agent="analyst", action="reject_action", payload=a); st.info("logged")

with tabs[5]:
    steps = LEDGER.steps(run, sel)
    st.caption(f"{len(steps)} ledger entries for this incident (hash-chained, append-only)")
    for s in steps:
        with st.expander(f"#{s['seq']} {s['agent']} · {s['action']}"):
            st.json(s["payload"], expanded=False)

with tabs[6]:
    st.write("Your decision is stored in the ledger and used to recalibrate the coordinator.")
    comment = st.text_input("Comment")
    b1, b2 = st.columns(2)
    if b1.button("Confirm: true attack"):
        LEDGER.add_feedback(run, sel, "confirm_attack", 1, comment); st.success("Feedback stored")
    if b2.button("Mark: false positive / benign"):
        LEDGER.add_feedback(run, sel, "false_positive", 0, comment); st.success("Feedback stored")
    fb = LEDGER.feedback()
    st.caption(f"{len(fb)} feedback item(s) stored")
    if fb and st.button("Recalibrate coordinator with feedback"):
        from mathreat.evaluation import calibrate
        coord, Xc, yc = calibrate(range(100, 103))
        Xf, yf = [], []
        for item in fb:
            s = int(item["run_id"].rsplit("_s", 1)[1])
            r = detect_and_correlate(s)
            m = {i["incident_id"]: i for i in r["incidents"]}
            if item["incident"] in m:
                Xf.append(incident_features(m[item["incident"]], r["by_id"])); yf.append(item["label"])
        new = Coordinator.load().recalibrate(Xc, yc, Xf, yf)
        new.save()
        st.success(f"Coordinator refitted with {len(Xf)} analyst label(s); saved to models/coordinator.json")
