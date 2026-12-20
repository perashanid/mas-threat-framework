"""Correlation agent: group findings into incidents with a shared-entity graph.

Nodes are findings; two findings are linked when their events share an entity
(user, host, IP, domain, file hash) within `window`. Cross-modal links come
from entity *bridges*: an e-mail URL domain resolves (DNS event) to an IP that
later appears in network flows. High-degree "hub" entities (domain controller,
shared servers, backup targets) are
suppressed, because linking through them merges unrelated activity. Hubness is
measured as the number of distinct users an entity is shared with (see hub_entities).

Seeds are alerts (score >= ALERT_THRESHOLD); observations (lower-scored
findings) are attached afterwards if they share an entity with an incident.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from .detectors import ALERT_THRESHOLD

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
GENERIC_USERS = {"admin", "IIS APPPOOL"}       # shared accounts: link only together with host


def entities(e: dict) -> set[str]:
    ents = set()
    if e.get("user") and e["user"] not in GENERIC_USERS:
        ents.add(f"user:{e['user']}")
    elif e.get("user"):
        ents.add(f"user:{e['user']}@{e.get('host')}")
    if e.get("host"):
        ents.add(f"host:{e['host']}")
    for k in ("src_ip", "dst_ip"):
        if e.get(k):
            ents.add(f"ip:{e[k]}")
    d = e.get("details", {})
    for u in d.get("urls", []) or []:
        if u.count("/") >= 2:
            host = u.split("/")[2].split(":")[0].lower()
            ents.add(f"ip:{host}" if IP_RE.fullmatch(host) else f"domain:{host}")
    if d.get("query"):
        ents.add(f"domain:{d['query'].lower()}")
    if d.get("answer"):
        ents.add(f"ip:{d['answer']}")
    if d.get("sha256"):
        ents.add(f"sha256:{d['sha256']}")
    if d.get("remote_host"):
        ents.add(f"host:{d['remote_host']}")
    return ents


def hub_entities(events: list[dict], hub_frac: float = 0.25) -> set[str]:
    """Entities shared by many *different users* (domain controller, shared servers, backup
    targets). Raw frequency is the wrong measure: a compromised workstation is frequent
    because of the attack itself, yet it belongs to one user and must stay linkable."""
    users_of: dict[str, set] = {}
    all_users = set()
    for e in events:
        us = {e["user"]} if e.get("user") else set()
        if (e.get("host") or "").startswith("WS-"):
            us.add(e["host"][3:].lower())
        us = {u.lower() for u in us}
        all_users |= us
        for ent in entities(e):
            if not ent.startswith("user:"):
                users_of.setdefault(ent, set()).update(us)
    limit = max(5, hub_frac * len(all_users))
    return {ent for ent, us in users_of.items() if len(us) >= limit}


class _UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def correlate(findings, events_by_id: dict, window=timedelta(hours=2), hub_frac=0.25,
              bridge_events: list[dict] | None = None):
    """Return a list of incident dicts: {incident_id, finding_ids, event_ids, entities, ...}."""
    hubs = hub_entities(list(events_by_id.values()), hub_frac)
    alerts = sorted([f for f in findings if f.score >= ALERT_THRESHOLD], key=lambda f: events_by_id[f.event_id]["ts"])
    obs = [f for f in findings if 0.2 <= f.score < ALERT_THRESHOLD]

    # bridges (e.g. DNS domain -> IP) let entities alias each other
    alias = _UF()
    for e in bridge_events or []:
        ents = sorted(entities(e) - hubs)
        doms = [x for x in ents if x.startswith("domain:")]
        ips = [x for x in ents if x.startswith("ip:") and not x.startswith("ip:10.")]
        for d in doms:
            for ip in ips:
                alias.union(d, ip)

    uf, last = _UF(), {}
    for f in alerts:
        e = events_by_id[f.event_id]
        t = datetime.fromisoformat(e["ts"])
        uf.find(f.event_id)
        for ent in entities(e) - hubs:
            key = alias.find(ent)
            if key in last and t - last[key][1] <= window:
                uf.union(f.event_id, last[key][0])
            last[key] = (f.event_id, t)

    groups: dict[str, list] = {}
    for f in alerts:
        groups.setdefault(uf.find(f.event_id), []).append(f)

    incidents = []
    for n, members in enumerate(sorted(groups.values(), key=lambda m: events_by_id[m[0].event_id]["ts"])):
        ev = [events_by_id[f.event_id] for f in members]
        ents = {alias.find(x) for e in ev for x in entities(e) - hubs}
        t0 = min(datetime.fromisoformat(e["ts"]) for e in ev) - window
        t1 = max(datetime.fromisoformat(e["ts"]) for e in ev) + window
        attached = [o for o in obs
                    if t0 <= datetime.fromisoformat(events_by_id[o.event_id]["ts"]) <= t1
                    and {alias.find(x) for x in entities(events_by_id[o.event_id]) - hubs} & ents]
        allf = members + attached
        incidents.append({
            "incident_id": f"INC-{n:03d}",
            "findings": allf,
            "event_ids": sorted({f.event_id for f in allf}, key=lambda i: events_by_id[i]["ts"]),
            "entities": sorted(ents),
            "start": min(events_by_id[f.event_id]["ts"] for f in allf),
            "end": max(events_by_id[f.event_id]["ts"] for f in allf),
        })
    return incidents
