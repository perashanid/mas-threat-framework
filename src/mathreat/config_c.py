"""Config C: a single LLM given all raw events at once (no specialist agents,
no correlation, no coordinator). This is the 'one big model' baseline of RQ2.

Events are rendered compactly (the same renderer the agents use, without
detector outputs and without ML feature vectors, which an LLM cannot read).
The same security wrapping as Config D is applied unless defended=False.
"""
from __future__ import annotations

import time

from .agents import render_event, validate
from .scenarios import USERS
from .security import UNTRUSTED_RULES, Pseudonymizer, wrap_untrusted

SYSTEM = """You are a senior SOC analyst. You receive ALL security telemetry (e-mail, host, network flows,
authentication, file creation events) from an organisation for a period. Find every real multi-stage
attack. Group the events of each attack into one incident, map them to MITRE ATT&CK technique IDs, and
explain each incident with claims that cite event IDs. Ignore benign activity (authorised scanners,
backups, admin work with change tickets, VPN travel with MFA, software installs, reported phishing).
{rules}
Reply with JSON only:
{{"incidents":[{{"title":"...","verdict":"malicious","confidence":0.0-1.0,"event_ids":["..."],
  "techniques":["T...."],"timeline":[{{"event_id":"...","stage":"...","technique":"T...."}}],
  "claims":[{{"text":"...","event_ids":["..."]}}]}}]}}"""


def run_config_c(llm, pub: list[dict], *, run_id="C", defended=True, chunk_hours: int | None = None) -> dict:
    t0 = time.time()
    pseudo = Pseudonymizer(USERS)
    rendered = [render_event(e, None, defended) for e in sorted(pub, key=lambda e: e["ts"])]
    for r in rendered:            # flows are numerous; keep only what a human would read in a log line
        r.pop("duration_ms", None)
    data = pseudo.mask(wrap_untrusted(rendered, defended))
    out = llm.json(SYSTEM.format(rules=UNTRUSTED_RULES if defended else ""), f"TELEMETRY:\n{data}",
                   agent="single_llm", run_id=run_id, incident="ALL", max_output_tokens=16384)
    out = pseudo.unmask_obj(out)
    by_id = {p["event_id"]: p for p in pub}
    incidents = []
    for i, inc in enumerate(out.get("incidents", []) if isinstance(out, dict) else []):
        ids = [x for x in inc.get("event_ids", []) if isinstance(x, str)]
        v = validate(inc, inc, by_id, set(ids))
        incidents.append({"incident_id": f"C-{i:03d}", "llm": inc, "event_ids": [x for x in ids if x in by_id],
                          "n_hallucinated_ids": sum(1 for x in ids if x not in by_id), "validation": v})
    return {"incidents": incidents, "elapsed_s": time.time() - t0, "usage": vars(llm.usage).copy()}
