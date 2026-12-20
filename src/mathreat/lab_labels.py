"""Ground truth for lab runs, derived from attack-framework execution logs.

Supported logs
  * Atomic Red Team, default CSV logger  (Invoke-AtomicTest ... -ExecutionLogPath run.csv)
  * Atomic Red Team, ATTiRe JSON logger  (-LoggingModule "Attire-ExecutionLogger")
  * MITRE Caldera operation report       (Operations -> Download report, full JSON)
  * benign_activities.csv                (kind,host,start,end[,name]) written by whoever runs the
                                          benign look-alike activities (admin tasks, scans, installs)

Each attack log file becomes one attack scenario (`<run>-ATK-nn`); each benign row becomes one
benign look-alike scenario (`<run>-BEN-nn`). The id format matches the synthetic benchmark, so the
same evaluation code (scenario_metrics, correlation_metrics) is reused unchanged.

Labelling rules, strongest first
  1. process lineage: host events whose pid/ppid descends from the executor pid of a step
  2. C2 channel: network/DNS events to or from an inventory host with role "attacker" while an
     operation is running (e.g. the Caldera agent's beacons), labelled T1071.001 / c2
  3. time window: other events on the step's host (or with its IP) within [start - pre, end + post]
Rule 3 is noisy by nature (it also catches unrelated background on that host). Every label records
which rule produced it, and run_lab.py reports the share per rule so the noise can be judged.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .lab_ingest import Inventory, to_utc_naive
from .schema import Event

TACTIC_STAGE = {
    "reconnaissance": "recon", "resource-development": "recon", "initial-access": "delivery",
    "execution": "execution", "persistence": "persistence", "privilege-escalation": "execution",
    "defense-evasion": "execution", "stealth": "execution", "credential-access": "credential",
    "discovery": "discovery", "lateral-movement": "lateral", "collection": "collection",
    "command-and-control": "c2", "exfiltration": "exfil", "impact": "impact",
}
DEFAULT_STEP_SECONDS = 120          # Atomic CSV logs only a start time


@dataclass
class Step:
    scenario_id: str
    kind: str
    is_attack: bool
    host: str | None
    ips: set
    technique: str | None
    stage: str | None
    start: datetime
    end: datetime
    name: str = ""
    pid: str | None = None
    op_window: tuple | None = None      # whole operation (Caldera report start/finish), for the C2 channel
    labelled_events: list = field(default_factory=list)


def _stage(technique: str | None, tactic: str | None = None) -> str | None:
    if tactic:
        return TACTIC_STAGE.get(tactic.lower().replace(" ", "-"))
    if not technique:
        return None
    from .agents import attack_kb
    kb = attack_kb()
    t = kb.get(technique) or kb.get(technique.split(".")[0]) or {}
    return next((TACTIC_STAGE[x] for x in t.get("tactics", []) if x in TACTIC_STAGE), None)


def _host(h):
    return (h or "").split(".")[0].lower() or None


# --------------------------------------------------------------------- parsers
def parse_atomic_csv(path: Path, sid: str) -> list[Step]:
    rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
    rows.sort(key=lambda r: r["Execution Time (UTC)"])
    steps = []
    for i, r in enumerate(rows):
        start = to_utc_naive(r["Execution Time (UTC)"])
        nxt = to_utc_naive(rows[i + 1]["Execution Time (UTC)"]) if i + 1 < len(rows) else None
        end = min(start + timedelta(seconds=DEFAULT_STEP_SECONDS), nxt) if nxt else start + timedelta(seconds=DEFAULT_STEP_SECONDS)
        tech = r.get("Technique", "").strip().upper() or None
        steps.append(Step(sid, "atomic", True, _host(r.get("Hostname")), {r.get("IP Address", "").strip()} - {""},
                          tech, _stage(tech), start, end, r.get("Test Name", ""), (r.get("ProcessId") or "").strip() or None))
    return steps


def parse_attire(path: Path, sid: str) -> list[Step]:
    d = json.loads(path.read_text(encoding="utf-8-sig"))
    tgt = (d.get("execution-data") or {}).get("target", {}) or {}
    host, ips = _host(tgt.get("host")), {tgt.get("ip")} - {None, ""}
    steps = []
    for p in d.get("procedures", []):
        tech = (p.get("mitre-technique-id") or "").upper() or None
        for s in p.get("steps", []) or [{}]:
            a = s.get("time-start") or p.get("procedure-start")
            b = s.get("time-stop") or s.get("time-start")
            if not a:
                continue
            start = to_utc_naive(a)
            end = to_utc_naive(b) if b else start + timedelta(seconds=DEFAULT_STEP_SECONDS)
            steps.append(Step(sid, "atomic", True, host, ips, tech, _stage(tech), start, max(end, start),
                              p.get("procedure-name", "")))
    return steps


def parse_caldera(path: Path, sid: str) -> list[Step]:
    d = json.loads(path.read_text(encoding="utf-8"))
    agents = {a.get("paw"): a for a in d.get("host_group", [])}
    op = (to_utc_naive(d["start"]), to_utc_naive(d["finish"])) if d.get("start") and d.get("finish") else None
    steps = []
    for paw, block in (d.get("steps") or {}).items():
        a = agents.get(paw, {})
        host, ips = _host(a.get("host")), set(a.get("host_ip_addrs") or [])
        for s in block.get("steps", []):
            times = [to_utc_naive(s[k]) for k in ("delegated", "run", "collect", "finish", "agent_reported_time") if s.get(k)]
            if not times:
                continue
            att = s.get("attack") or {}
            tech = (att.get("technique_id") or "").upper() or None
            steps.append(Step(sid, "caldera", True, host, ips, tech, _stage(tech, att.get("tactic")),
                              min(times), max(times), s.get("name") or s.get("ability_id", ""),
                              str(s["pid"]) if s.get("pid") else None, op))
    return steps


def parse_benign(path: Path, run_id: str, start_index: int = 1) -> list[Step]:
    steps = []
    for k, r in enumerate(csv.DictReader(path.open(encoding="utf-8")), start_index):
        steps.append(Step(f"{run_id}-BEN-{k:02d}", r["kind"], False, _host(r["host"]), set(), None, None,
                          to_utc_naive(r["start"]), to_utc_naive(r["end"]), r.get("name", r["kind"])))
    return steps


def load_steps(labels_dir: Path, run_id: str) -> list[Step]:
    """Every *.csv / *.json in labels_dir is an attack log, except benign_activities.csv."""
    steps, k = [], 0
    for p in sorted(Path(labels_dir).iterdir()):
        if p.name == "benign_activities.csv":
            continue
        if p.suffix.lower() not in (".csv", ".json"):
            continue
        k += 1
        sid = f"{run_id}-ATK-{k:02d}"
        if p.suffix.lower() == ".csv":
            steps += parse_atomic_csv(p, sid)
        else:
            head = json.loads(p.read_text(encoding="utf-8-sig"))
            steps += parse_caldera(p, sid) if "host_group" in head or "steps" in head and isinstance(head["steps"], dict) \
                else parse_attire(p, sid)
    ben = Path(labels_dir) / "benign_activities.csv"
    if ben.exists():
        steps += parse_benign(ben, run_id)
    return steps


# -------------------------------------------------------------------- labelling
def _lineage(events: list[Event], host: str, root_pid: str, t0: datetime, t1: datetime) -> set[str]:
    """pids descending from root_pid on host, from process_start events inside the window."""
    pids, changed = {str(root_pid)}, True
    procs = [e for e in events if e.modality == "host" and _host(e.host) == host and e.details.get("pid")
             and t0 <= datetime.fromisoformat(e.ts) <= t1]
    while changed:
        changed = False
        for e in procs:
            if str(e.details.get("ppid")) in pids and str(e.details["pid"]) not in pids:
                pids.add(str(e.details["pid"])); changed = True
    return pids


def label_events(events: list[Event], steps: list[Step], inv: Inventory, *, pre_s: int = 5, post_s: int = 120) -> dict:
    """Attach ground truth to events in place. Returns label provenance counts."""
    prov = {"lineage": 0, "c2_channel": 0, "window": 0, "benign_window": 0}
    pre, post = timedelta(seconds=pre_s), timedelta(seconds=post_s)
    attacker_ips = {ip for ip, h in inv.by_ip.items() if inv.roles.get(h) == "attacker"}
    ts = {e.event_id: datetime.fromisoformat(e.ts) for e in events}

    def assign(e, s, rule):
        e.scenario_id, e.scenario_kind = s.scenario_id, s.kind
        if s.is_attack:
            e.is_malicious, e.technique, e.stage = True, s.technique, s.stage
        s.labelled_events.append(e.event_id)
        prov[rule] += 1

    attacks = [s for s in steps if s.is_attack]
    # 1. lineage; when steps share an executor pid (common with Atomic), the most recent step whose window
    #    contains the event wins, so later techniques are not credited to earlier ones
    for s in sorted(attacks, key=lambda s: s.start, reverse=True):
        if s.pid and s.host:
            pids = _lineage(events, s.host, s.pid, s.start - pre, s.end + post)
            for e in events:
                if (e.modality == "host" and _host(e.host) == s.host and not e.is_malicious
                        and str(e.details.get("pid")) in pids and s.start - pre <= ts[e.event_id] <= s.end + post):
                    assign(e, s, "lineage")
    # 2. C2 channel during an operation
    if attacker_ips:
        by_sid = {}
        for s in attacks:
            lo, hi = s.op_window or (s.start, s.end)
            a, b = by_sid.get(s.scenario_id, (lo, hi))
            by_sid[s.scenario_id] = (min(a, lo), max(b, hi))
        for sid, (a, b) in by_sid.items():
            proto = next(s for s in attacks if s.scenario_id == sid)
            c2 = Step(sid, proto.kind, True, None, set(), "T1071.001", "c2", a, b, "c2 channel")
            for e in events:
                if (e.modality == "network" and not e.is_malicious and a - pre <= ts[e.event_id] <= b + post
                        and ({e.src_ip, e.dst_ip} & attacker_ips or (e.details.get("answer") in attacker_ips))):
                    assign(e, c2, "c2_channel")
            steps.append(c2)
    # 3. time windows (attack first, then benign look-alikes)
    for s in sorted(steps, key=lambda s: not s.is_attack):
        if s.technique == "T1071.001" and s.name == "c2 channel":
            continue
        for e in events:
            if not e.scenario_id.endswith("-BG"):          # already labelled by a stronger rule
                continue
            on_host = (s.host and _host(e.host) == s.host) or (s.ips and ({e.src_ip, e.dst_ip} & s.ips))
            if on_host and s.start - pre <= ts[e.event_id] <= s.end + post:
                assign(e, s, "window" if s.is_attack else "benign_window")
    return prov
