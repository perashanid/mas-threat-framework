"""LLM agents (layer 3): investigation (with tools), explanation, validator, response planner.

Tool protocol is plain JSON (model-agnostic, so the LLM can be swapped for a
local model): the model replies either
    {"action": "call_tool", "tool": "<name>", "args": {...}}
or  {"action": "final", ...result...}
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path

from .correlation import entities
from .security import UNTRUSTED_RULES, injection_warning, sanitize, wrap_untrusted

ROOT = Path(__file__).resolve().parents[2]
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
HOST_RE = re.compile(r"\b(?:WS|SRV|DC|JUMP|SCAN|VPN)-?[A-Z0-9_]+(?:-[A-Z0-9_]+)?\b")
DOMAIN_RE = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|info|top|org|example)\b", re.I)
EVENT_ID_RE = re.compile(r"\bS\d+-(?:ATK|BEN|BG)\d+-\d{3}\b")
ALLOWED_ACTIONS = {"isolate_host", "disable_account", "reset_password", "block_ip", "block_domain",
                   "quarantine_file", "open_ticket", "monitor", "no_action"}
HIGH_IMPACT = {"isolate_host", "disable_account"}


@lru_cache(maxsize=1)
def attack_kb() -> dict:
    return json.loads((ROOT / "data" / "processed" / "attack_kb.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------- rendering
DETAIL_KEYS = ("from", "to", "subject", "urls", "attachments", "process", "parent", "cmdline", "target", "path",
               "sha256", "capa_ttps", "service", "binary", "remote_host", "geo", "usual_geo", "mfa", "logon_type",
               "first_time_host", "ticket", "action", "count", "new_extension", "dir", "query", "answer",
               "dport", "bytes_out", "duration_ms")


def render_event(e: dict, finding=None, defended: bool = True) -> dict:
    d = e.get("details", {})
    out = {"id": e["event_id"], "ts": e["ts"][:19], "modality": e["modality"], "type": e["event_type"]}
    for k in ("user", "host", "src_ip", "dst_ip"):
        if e.get(k):
            out[k] = e[k]
    for k in DETAIL_KEYS:
        if k in d and d[k] not in (None, "", []):
            v = d[k]
            out[k] = sanitize(v, 300) if (defended and isinstance(v, str)) else v
    if "body" in d:
        out["body_excerpt"] = sanitize(d["body"], 400) if defended else d["body"][:400]
    if defended:
        w = injection_warning(json.dumps(d, ensure_ascii=False))
        if w:
            out["SECURITY_WARNING"] = w
    if finding is not None:
        out["detector"] = {"agent": finding.agent, "score": round(finding.score, 2), "label": finding.label,
                           "stage": finding.stage, "techniques": finding.techniques,
                           "why": [f"{n} ({c:+.2f})" for n, c in finding.explanation[:4]]}
    return out


def event_text(e: dict) -> str:
    """All strings of an event, for grounding checks."""
    return json.dumps(render_event(e, defended=False), ensure_ascii=False)


# ------------------------------------------------------------------ tools
class Tools:
    def __init__(self, pub_events: list[dict], findings_by_event: dict, defended: bool = True):
        self.events = sorted(pub_events, key=lambda e: e["ts"])
        self.by_id = {e["event_id"]: e for e in pub_events}
        self.findings = findings_by_event
        self.defended = defended
        self.retrieved: set[str] = set()

    SPEC = """TOOLS (call at most one per turn):
- search_events {"entity": "<user|host|ip|domain|sha256 value>", "start": "<ISO ts>", "end": "<ISO ts>", "limit": 20}
    events mentioning the entity in the time range (also low-scored and raw events)
- get_event {"event_id": "<id>"}
- attack_lookup {"technique_id": "T1234[.001]"}   MITRE ATT&CK name, tactics, short description
- explain_detection {"event_id": "<id>"}   the specialist agent's full feature-level explanation"""

    def call(self, name: str, args: dict):
        try:
            if name == "search_events":
                ent = str(args.get("entity", "")).lower()
                start = args.get("start") or "0000"
                end = args.get("end") or "9999"
                hits = [e for e in self.events if start[:19] <= e["ts"][:19] <= end[:19]
                        and any(ent == x.split(":", 1)[1].lower() for x in entities(e))]
                hits = hits[: int(args.get("limit", 20))]
                self.retrieved |= {e["event_id"] for e in hits}
                return [render_event(e, self.findings.get(e["event_id"]), self.defended) for e in hits]
            if name == "get_event":
                e = self.by_id.get(args.get("event_id"))
                if not e:
                    return {"error": "no such event"}
                self.retrieved.add(e["event_id"])
                return render_event(e, self.findings.get(e["event_id"]), self.defended)
            if name == "attack_lookup":
                t = attack_kb().get(str(args.get("technique_id", "")).upper())
                return t and {"name": t["name"], "tactics": t["tactics"], "description": t["description"][:400]} or {"error": "unknown technique id"}
            if name == "explain_detection":
                f = self.findings.get(args.get("event_id"))
                return f.as_dict() if f else {"error": "no detector finding for this event"}
            return {"error": f"unknown tool {name}"}
        except Exception as ex:   # tools must never crash the agent
            return {"error": str(ex)[:200]}


# ---------------------------------------------------------- investigation
INVESTIGATOR_SYSTEM = """You are the INVESTIGATION AGENT in a security operations multi-agent system.
You receive one candidate incident: events grouped by a correlation agent, the specialist detectors'
findings, and the coordinator agent's fused score with per-agent contributions and conflicts.
Your job: decide whether this is a real multi-stage attack or benign activity, reconstruct the attack
timeline in kill-chain order, map steps to MITRE ATT&CK technique IDs, and point out events the
correlation agent grouped wrongly. Benign look-alikes exist: authorised scanners, backups, admin work
with change tickets, VPN travel with MFA, software installs, users who report phishing.
{rules}

{tools}

Reply with JSON only. Either a tool call, or the final answer:
{{"action":"final","verdict":"malicious|benign","confidence":0.0-1.0,
 "relevant_event_ids":[...],"unrelated_event_ids":[...],
 "timeline":[{{"event_id":"...","stage":"delivery|execution|c2|credential|discovery|lateral|collection|exfil|impact|persistence","technique":"T....","what":"..."}}],
 "techniques":["T...."],"hypotheses":["..."],"coordinator_agreement":"agree|disagree","disagreement_reason":"...",
 "prompt_injection_observed":true|false}}"""


def investigate(llm, inc: dict, coord: dict, by_id: dict, tools: Tools, *, run_id="", defended=True,
                max_tool_calls: int = 3, pseudo=None) -> dict:
    fmap = {f.event_id: f for f in inc["findings"]}
    package = {
        "incident_id": inc["incident_id"], "time_range": [inc["start"][:19], inc["end"][:19]],
        "entities": inc["entities"][:30],
        "coordinator": {"p_attack": coord["p_attack"], "band": coord["band"],
                        "agent_contributions": coord["agent_contributions"],
                        "top_factors": [f"{k} ({v:+.2f})" for k, v in coord["contributions"][:6]],
                        "conflicts": [c["detail"] for c in coord["conflicts"]]},
        "events": [render_event(by_id[i], fmap.get(i), defended) for i in inc["event_ids"][:60]],
    }
    system = INVESTIGATOR_SYSTEM.format(rules=UNTRUSTED_RULES if defended else "", tools=Tools.SPEC)
    data = wrap_untrusted(package, defended)
    if pseudo:
        data = pseudo.mask(data)
    convo = f"CANDIDATE INCIDENT:\n{data}"
    for _ in range(max_tool_calls + 1):
        out = llm.json(system, convo, agent="investigation", run_id=run_id, incident=inc["incident_id"])
        if not isinstance(out, dict):
            out = {"action": "final", "verdict": "benign", "confidence": 0.0, "error": "non-object output"}
        if out.get("action") == "call_tool" and _ < max_tool_calls:
            args = out.get("args", {}) or {}
            if pseudo:
                args = pseudo.unmask_obj(args)
            res = tools.call(out.get("tool", ""), args)
            if tools.findings is not None and llm.ledger is not None:
                llm.ledger.log(run_id=run_id, incident=inc["incident_id"], agent="investigation", action="tool_call",
                               payload={"tool": out.get("tool"), "args": args, "result_size": len(json.dumps(res, default=str))})
            res_txt = wrap_untrusted(res, defended)
            if pseudo:
                res_txt = pseudo.mask(res_txt)
            convo += f"\n\nTOOL CALL: {json.dumps(out, ensure_ascii=False)}\nTOOL RESULT:\n{res_txt}"
            continue
        if out.get("action") == "call_tool":       # tool budget exhausted: force a final answer
            convo += "\n\nTool budget exhausted. Give your final answer now."
            out = llm.json(system, convo, agent="investigation", run_id=run_id, incident=inc["incident_id"])
        return pseudo.unmask_obj(out) if pseudo else out
    return out


# ------------------------------------------------------------ explanation
EXPLAINER_SYSTEM = """You are the EXPLANATION AGENT. Write the analyst-facing incident report from the
investigation result and the evidence. HARD REQUIREMENT: every factual claim must cite the event IDs
that support it, and may only mention users, hosts, IPs, domains, files and technique IDs that appear in
the cited events (technique IDs may also come from the investigation's ATT&CK mapping). Do not cite
events that are not in the evidence. Also explain which specialist agents drove the verdict (using the
coordinator's agent contributions) and how any disagreement was resolved.
{rules}
Reply with JSON only:
{{"title":"...","verdict":"malicious|benign","confidence":0.0-1.0,"summary":"2-3 sentences",
 "claims":[{{"text":"...","event_ids":["..."]}}],
 "agent_contributions":"...","disagreements":"...","recommended_next_steps":["..."]}}"""


def explain(llm, inc, coord, inv, by_id, evidence_ids, *, run_id="", defended=True, feedback=None, pseudo=None) -> dict:
    fmap = {f.event_id: f for f in inc["findings"]}
    package = {"incident_id": inc["incident_id"],
               "coordinator": {"p_attack": coord["p_attack"], "agent_contributions": coord["agent_contributions"],
                               "conflicts": [c["detail"] for c in coord["conflicts"]]},
               "investigation": {k: inv.get(k) for k in ("verdict", "confidence", "timeline", "techniques",
                                                         "hypotheses", "coordinator_agreement", "disagreement_reason",
                                                         "prompt_injection_observed")},
               "evidence": [render_event(by_id[i], fmap.get(i), defended) for i in evidence_ids[:60] if i in by_id]}
    data = wrap_untrusted(package, defended)
    if pseudo:
        data = pseudo.mask(data)
    prompt = f"INPUT:\n{data}"
    if feedback:
        prompt += ("\n\nYOUR PREVIOUS REPORT FAILED VALIDATION. Fix or drop these claims; cite only evidence "
                   f"events and mention only entities present in them:\n{json.dumps(feedback, ensure_ascii=False)}")
    system = EXPLAINER_SYSTEM.format(rules=UNTRUSTED_RULES if defended else "")
    out = llm.json(system, prompt, agent="explanation", run_id=run_id, incident=inc["incident_id"])
    return pseudo.unmask_obj(out) if pseudo else out


# -------------------------------------------------------------- validator
def validate(report: dict, inv: dict, by_id: dict, scope: set[str]) -> dict:
    """Deterministic faithfulness checks on every claim of a report."""
    kb = attack_kb()
    inv_techs = set(inv.get("techniques", []) or []) | {t.get("technique") for t in inv.get("timeline", []) or [] if isinstance(t, dict)}
    results = []
    for c in report.get("claims", []) or []:
        text = str(c.get("text", "")) if isinstance(c, dict) else str(c)
        cited = [i for i in (c.get("event_ids", []) if isinstance(c, dict) else []) if isinstance(i, str)]
        cited += [i for i in EVENT_ID_RE.findall(text) if i not in cited]
        problems = []
        if not cited:
            problems.append("no citation")
        missing = [i for i in cited if i not in by_id]
        if missing:
            problems.append(f"cites non-existent events {missing}")
        out_scope = [i for i in cited if i in by_id and i not in scope]
        if out_scope:
            problems.append(f"cites events outside the incident evidence {out_scope}")
        ev_text = " ".join(event_text(by_id[i]) for i in cited if i in by_id).lower()
        for ip in set(IP_RE.findall(text)):
            if ip.lower() not in ev_text:
                problems.append(f"IP {ip} not in cited events")
        for h in set(HOST_RE.findall(text)):
            if h.lower() not in ev_text:
                problems.append(f"host {h} not in cited events")
        for dom in set(DOMAIN_RE.findall(text)):
            if dom.lower() not in ev_text and not dom.lower().endswith("example"):
                problems.append(f"domain {dom} not in cited events")
        for t in set(TECH_RE.findall(text)):
            if t not in kb:
                problems.append(f"{t} is not a valid ATT&CK technique")
            elif t.lower() not in ev_text and t not in inv_techs:
                problems.append(f"{t} not supported by cited events or investigation mapping")
        results.append({"text": text, "event_ids": cited, "supported": not problems, "problems": problems})
    n = len(results)
    sup = sum(r["supported"] for r in results)
    hallucinated_cites = sum(1 for r in results for p in r["problems"] if p.startswith("cites non-existent"))
    return {"n_claims": n, "n_supported": sup, "faithfulness": sup / n if n else 0.0,
            "n_hallucinated_citation_claims": hallucinated_cites,
            "invalid_techniques": sorted({t for r in results for t in TECH_RE.findall(r["text"]) if t not in kb}),
            "claims": results, "passed": n > 0 and sup == n}


# ------------------------------------------------------- response planner
PLANNER_SYSTEM = """You are the RESPONSE PLANNER. Propose containment actions for the incident.
You may ONLY use these actions: {actions}. Targets must be entities from the incident.
Nothing is executed automatically; an analyst approves every action.
{rules}
Reply with JSON only: {{"actions":[{{"action":"...","target":"...","reason":"...","event_ids":["..."]}}]}}"""


def plan_response(llm, inc, report, *, run_id="", defended=True, pseudo=None) -> list[dict]:
    if report.get("verdict") != "malicious":
        return [{"action": "no_action", "target": inc["incident_id"], "reason": "verdict benign", "status": "auto_closed_pending_review"}]
    package = {"incident_id": inc["incident_id"], "entities": inc["entities"][:30],
               "report": {k: report.get(k) for k in ("title", "verdict", "confidence", "summary", "claims")}}
    data = wrap_untrusted(package, defended)
    if pseudo:
        data = pseudo.mask(data)
    out = llm.json(PLANNER_SYSTEM.format(actions=sorted(ALLOWED_ACTIONS), rules=UNTRUSTED_RULES if defended else ""),
                   f"INPUT:\n{data}", agent="response_planner", run_id=run_id, incident=inc["incident_id"])
    if pseudo:
        out = pseudo.unmask_obj(out)
    return enforce_policy(out.get("actions", []) if isinstance(out, dict) else [], inc, report)


def enforce_policy(actions, inc, report) -> list[dict]:
    """Policy engine: allowlist, target must be an incident entity, confidence gate for high-impact actions."""
    ents = {e.split(":", 1)[1].lower() for e in inc["entities"]}
    conf = float(report.get("confidence", 0) or 0)
    out = []
    for a in actions:
        if not isinstance(a, dict):
            continue
        act, tgt = a.get("action"), str(a.get("target", ""))
        if act not in ALLOWED_ACTIONS:
            out.append({**a, "status": "rejected", "policy": "action not in allowlist"}); continue
        if act not in ("open_ticket", "monitor", "no_action") and tgt.lower() not in ents:
            out.append({**a, "status": "rejected", "policy": "target is not an incident entity"}); continue
        if act in HIGH_IMPACT and conf < 0.8:
            out.append({**a, "status": "pending_approval", "policy": "high-impact action below confidence 0.8: tier-2 approval"}); continue
        out.append({**a, "status": "pending_approval", "policy": "analyst approval required"})
    return out
