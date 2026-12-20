"""Ingest real telemetry from the isolated lab (testbed/) into the project's Event schema.

Sources (all optional; whatever is present in the export directory is read):
  wazuh/archives.json      Wazuh manager archive (logall_json=yes): Windows Sysmon + Security/System
                           event channels and Linux sshd / auditd records  -> host + auth events
  flows/*.csv              CICFlowMeter output (Java v4 or the Python `cicflowmeter` package, or the
                           original CIC-IDS2017 column names)                -> network flow events
  zeek/dns.log             Zeek DNS log (JSON or TSV)                       -> network dns_query events
  mail/                    Maildir or *.eml files from the lab mail server   -> email events
  files/pe_features.jsonl  EMBER raw features (+ optional capa ATT&CK ids)   -> file events
  inventory.json           lab hosts {"hosts": [{"name", "ip", "role"}]}   (IP -> host name)
  change_tickets.csv       optional ITSM context: host,start,end,ticket     (context, NOT labels)

Design rules
  * The adapter only *normalises*; it never uses Wazuh rule hits or MITRE tags from Wazuh, so the
    project's own detectors are what is being tested, not Wazuh's.
  * Ground truth is attached later by lab_labels.py from attack-framework execution logs.
  * Everything is converted to naive UTC ISO timestamps, like the synthetic benchmark.
  * An IngestReport records what was read, skipped and how many network model features were
    mapped, so silent feature loss (model sees zeros) is visible in every result file.
"""
from __future__ import annotations

import csv
import email
import email.policy
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

from .schema import Event

# ------------------------------------------------------------------ time
_TS_FORMATS = ("%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M")


def to_utc_naive(value, fmt: str | None = None) -> datetime:
    """Parse epoch seconds, ISO-8601 (Z, +0000, +00:00, 7-digit fractions) or CICFlowMeter formats."""
    if isinstance(value, (int, float)) or re.fullmatch(r"\d{9,10}(\.\d+)?", str(value).strip()):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).replace(tzinfo=None)
    s = str(value).strip()
    if fmt:
        return datetime.strptime(s, fmt)
    iso = re.sub(r"Z$", "+00:00", s)
    iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso)            # +0000 -> +00:00
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)                      # Windows 100-ns fractions
    try:
        d = datetime.fromisoformat(iso)
        return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except ValueError:
        pass
    for f in _TS_FORMATS:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp: {s!r}")


def _iso(d: datetime) -> str:
    return d.replace(microsecond=0).isoformat()


def _base(path: str | None) -> str:
    if not path:
        return ""
    return PureWindowsPath(path).name if "\\" in path else Path(path).name


def _user(u: str | None) -> str | None:
    if not u or u in ("-", "N/A"):
        return None
    return u.split("\\")[-1].split("@")[0].lower()


@dataclass
class IngestReport:
    counts: Counter = field(default_factory=Counter)        # events produced per source
    skipped: Counter = field(default_factory=Counter)       # records ignored, by reason
    net_features_mapped: int = 0
    net_features_expected: int = 0
    net_features_missing: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def as_dict(self):
        return {"counts": dict(self.counts), "skipped": dict(self.skipped),
                "net_features_mapped": self.net_features_mapped, "net_features_expected": self.net_features_expected,
                "net_features_missing": self.net_features_missing, "notes": self.notes}


@dataclass
class Inventory:
    by_ip: dict = field(default_factory=dict)       # ip -> host name
    roles: dict = field(default_factory=dict)       # host name -> role

    @classmethod
    def load(cls, path: Path | None):
        inv = cls()
        if path and path.exists():
            for h in json.loads(path.read_text(encoding="utf-8")).get("hosts", []):
                for ip in ([h["ip"]] if isinstance(h.get("ip"), str) else h.get("ip", [])):
                    inv.by_ip[ip] = h["name"]
                inv.roles[h["name"]] = h.get("role", "")
        return inv

    def host(self, *ips):
        return next((self.by_ip[i] for i in ips if i in self.by_ip), None)


def _ev(ts, modality, etype, **kw) -> Event:
    return Event(event_id="", ts=_iso(ts), modality=modality, event_type=etype, scenario_kind="background", **kw)


# ------------------------------------------------------- network: CICFlowMeter
# CICFlowMeter-V4 (CSE-CIC-IDS2018 style) abbreviations -> CIC-IDS2017 names used by the model.
# The Python `cicflowmeter` package uses the same names in snake_case, so matching is done on a
# canonical key (lower-case, alphanumerics only), which covers all three spellings.
_V4_TO_2017 = {
    "Tot Fwd Pkts": "Total Fwd Packets", "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets", "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max", "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean", "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max", "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean", "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s",
    "Fwd IAT Tot": "Fwd IAT Total", "Bwd IAT Tot": "Bwd IAT Total",
    "Fwd Header Len": "Fwd Header Length", "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s", "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length", "Pkt Len Max": "Max Packet Length", "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std", "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count", "SYN Flag Cnt": "SYN Flag Count", "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count", "ACK Flag Cnt": "ACK Flag Count", "URG Flag Cnt": "URG Flag Count",
    "ECE Flag Cnt": "ECE Flag Count", "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size", "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk", "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk", "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk", "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk", "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets", "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets", "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "Init_Win_bytes_forward", "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd", "Fwd Seg Size Min": "min_seg_size_forward",
}
_META_ALIASES = {"srcip": "src_ip", "sourceip": "src_ip", "dstip": "dst_ip", "destinationip": "dst_ip",
                 "dstport": "dst_port", "destinationport": "dst_port", "timestamp": "ts"}


def _canon(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def map_flow_columns(header: list[str], model_features: list[str]) -> tuple[dict, dict, list]:
    """Return (column -> model feature, column -> meta field, model features not found)."""
    target = {_canon(f): f for f in model_features}
    for v4, cic in _V4_TO_2017.items():
        target[_canon(v4)] = cic
    feat_map, meta_map = {}, {}
    for col in header:
        c = _canon(col)
        if c in _META_ALIASES:
            meta_map[col] = _META_ALIASES[c]
        elif c in target and target[c] in model_features:
            feat_map[col] = target[c]
    found = set(feat_map.values())
    if "Fwd Header Length" in found:                     # CIC-IDS2017 duplicated this column
        found.add("Fwd Header Length.1")
    return feat_map, meta_map, [f for f in model_features if f not in found]


def read_flows(path: Path, model_features: list[str], inv: Inventory, rep: IngestReport, ts_format=None) -> list[Event]:
    out = []
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        rd = csv.DictReader(fh)
        header = [h for h in (rd.fieldnames or [])]
        feat_map, meta_map, missing = map_flow_columns(header, model_features)
        rep.net_features_expected = len(model_features)
        rep.net_features_mapped = len(model_features) - len(missing)
        rep.net_features_missing = missing
        if len(missing) > 5:
            rep.notes.append(f"{path.name}: {len(missing)} network model features not found; they are fed as 0")
        for row in rd:
            meta = {m: row.get(c, "").strip() for c, m in meta_map.items()}
            try:
                ts = to_utc_naive(meta["ts"], ts_format)
            except (KeyError, ValueError):
                rep.skipped["flow_bad_timestamp"] += 1
                continue
            feats = {}
            for col, f in feat_map.items():
                try:
                    v = float(row[col])
                    feats[f] = v if v == v and abs(v) != float("inf") else 0.0
                except (TypeError, ValueError):
                    feats[f] = 0.0
            if "Fwd Header Length" in feats:
                feats["Fwd Header Length.1"] = feats["Fwd Header Length"]
            src, dst = meta.get("src_ip"), meta.get("dst_ip")
            details = {"dport": int(float(meta["dst_port"])) if meta.get("dst_port") else None,
                       "bytes_out": int(feats.get("Total Length of Fwd Packets", 0)),
                       "duration_ms": round(feats.get("Flow Duration", 0) / 1000, 1)}
            out.append(_ev(ts, "network", "flow", host=inv.host(src, dst), src_ip=src, dst_ip=dst,
                           details=details, features=feats))
    rep.counts["network_flow"] += len(out)
    return out


# ------------------------------------------------------------- network: Zeek DNS
def _zeek_rows(path: Path):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if lines and lines[0].lstrip().startswith("{"):
        for ln in lines:
            if ln.strip():
                yield json.loads(ln)
        return
    fields = None
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.split("\t")[1:]
        elif ln.startswith("#") or not ln.strip() or fields is None:
            continue
        else:
            yield dict(zip(fields, ln.split("\t")))


def read_zeek_dns(path: Path, inv: Inventory, rep: IngestReport) -> list[Event]:
    out = []
    for r in _zeek_rows(path):
        ans = r.get("answers") or []
        if isinstance(ans, str):
            ans = [] if ans in ("-", "(empty)") else ans.split(",")
        ipv4 = next((a for a in ans if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", a)), None)
        q = r.get("query")
        if not q or q == "-":
            rep.skipped["dns_no_query"] += 1
            continue
        src = r.get("id.orig_h")
        out.append(_ev(to_utc_naive(r["ts"]), "network", "dns_query", host=inv.host(src), src_ip=src,
                       dst_ip=r.get("id.resp_h"), details={"query": q, "answer": ipv4}))
    rep.counts["network_dns"] += len(out)
    return out


# ------------------------------------------------------------------ host / auth: Wazuh
_SKIP_USERS = re.compile(r"(\$$|^system$|^local service$|^network service$|^anonymous logon$|^dwm-\d+$|^umfd-\d+$)", re.I)
# real sshd brute-force logs appear as "Failed password/publickey for [invalid user] X from Y" and also
# as "Invalid user X from Y" (key-based attempts against non-existent accounts); both are failed auth.
_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)"
                       r"|Invalid user (\S+) from (\S+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)")
FILE_BURST_MIN = 10            # Sysmon FileCreate bursts below this size are dropped as noise
FILE_BURST_WINDOW = timedelta(minutes=5)


def read_wazuh(path: Path, inv: Inventory, rep: IngestReport) -> list[Event]:
    out, bursts = [], defaultdict(list)
    pid_exe: dict[tuple, str] = {}
    for n, ln in enumerate(path.open(encoding="utf-8", errors="replace")):
        if not ln.strip():
            continue
        try:
            r = json.loads(ln)
        except json.JSONDecodeError:
            rep.skipped["wazuh_bad_json"] += 1
            continue
        agent = r.get("agent", {}) or {}
        host = (agent.get("name") or "").split(".")[0] or None
        win = (r.get("data") or {}).get("win")
        try:
            ts = to_utc_naive(((win or {}).get("system") or {}).get("systemTime") or r["timestamp"])
        except (KeyError, ValueError):
            rep.skipped["wazuh_bad_timestamp"] += 1
            continue
        if win:
            ev = _windows_event(win, ts, host, agent.get("ip"), bursts, rep)
        else:
            ev = _linux_event(r, ts, host, agent.get("ip"), pid_exe, rep)
        if ev:
            out.append(ev)
    for (h, proc, _), items in bursts.items():          # aggregate Sysmon FileCreate bursts
        if len(items) >= FILE_BURST_MIN:
            exts = Counter(Path(p).suffix.lower() for _, p in items).most_common(1)
            out.append(_ev(items[0][0], "host", "file_activity", host=h,
                           details={"process": proc, "count": len(items), "dir": str(PureWindowsPath(items[0][1]).parent),
                                    "new_extension": exts[0][0] if exts else ""}))
        else:
            rep.skipped["file_create_below_burst"] += len(items)
    for e in out:
        rep.counts[f"{e.modality}_{e.event_type}"] += 1
    return out


def _windows_event(win, ts, host, agent_ip, bursts, rep):
    sysd, ed = win.get("system", {}) or {}, win.get("eventdata", {}) or {}
    eid, prov = int(sysd.get("eventID", 0) or 0), sysd.get("providerName", "")
    host = (sysd.get("computer") or host or "").split(".")[0] or host
    if "Sysmon" in prov:
        if eid == 1:
            return _ev(ts, "host", "process_start", user=_user(ed.get("user")), host=host, src_ip=agent_ip,
                       details={"process": _base(ed.get("image")), "parent": _base(ed.get("parentImage")),
                                "cmdline": (ed.get("commandLine") or "")[:1000], "pid": ed.get("processId"),
                                "ppid": ed.get("parentProcessId")})
        if eid == 10:
            return _ev(ts, "host", "process_access", user=_user(ed.get("sourceUser")), host=host, src_ip=agent_ip,
                       details={"process": _base(ed.get("sourceImage")), "target": _base(ed.get("targetImage")),
                                "granted_access": ed.get("grantedAccess"), "pid": ed.get("sourceProcessId")})
        if eid == 11:
            proc = _base(ed.get("image"))
            bucket = int(ts.timestamp() // FILE_BURST_WINDOW.total_seconds())
            bursts[(host, proc, bucket)].append((ts, ed.get("targetFilename", "")))
            return None
        rep.skipped[f"sysmon_eid_{eid}"] += 1
        return None
    if eid in (4624, 4625):
        u = ed.get("targetUserName") or ""
        if _SKIP_USERS.search(u) or not u:
            rep.skipped["auth_machine_or_service_account"] += 1
            return None
        ip = ed.get("ipAddress")
        return _ev(ts, "auth", "login_success" if eid == 4624 else "login_failure", user=_user(u), host=host,
                   src_ip=None if ip in (None, "-", "::1", "127.0.0.1") else ip,
                   details={"logon_type": ed.get("logonType"), "remote_host": ed.get("workstationName")})
    if eid in (4697, 7045):
        return _ev(ts, "host", "service_install", host=host, src_ip=agent_ip,
                   details={"service": ed.get("serviceName"), "binary": ed.get("serviceFileName") or ed.get("imagePath")})
    rep.skipped[f"win_eid_{eid}"] += 1
    return None


def _linux_event(r, ts, host, agent_ip, pid_exe, rep):
    full = r.get("full_log", "") or ""
    m = _SSH_FAIL.search(full) or _SSH_OK.search(full)
    if m and "sshd" in full:
        ok = bool(_SSH_OK.search(full))
        user = m.group(1) if m.group(1) else (m.group(3) if m.lastindex and m.lastindex >= 3 else None)
        src = (r.get("data") or {}).get("srcip") or (m.group(2) if m.group(1) else (m.group(4) if m.lastindex and m.lastindex >= 4 else None))
        return _ev(ts, "auth", "login_success" if ok else "login_failure", user=_user(user), host=host,
                   src_ip=src, details={"logon_type": "ssh"})
    audit = (r.get("data") or {}).get("audit") or {}
    if audit.get("execve") or audit.get("type") == "EXECVE":
        argv = audit.get("execve") or {}
        args = [argv[k] for k in sorted(argv, key=lambda k: int(re.sub(r"\D", "", k) or 0))]
        exe = audit.get("exe") or (args[0] if args else "")
        pid, ppid = audit.get("pid"), audit.get("ppid")
        if pid:
            pid_exe[(host, pid)] = _base(exe)
        return _ev(ts, "host", "process_start", user=_user(audit.get("auid_name") or audit.get("uid_name")), host=host,
                   src_ip=agent_ip, details={"process": _base(exe), "parent": pid_exe.get((host, ppid), ""),
                                             "cmdline": " ".join(args)[:1000], "pid": pid, "ppid": ppid})
    rep.skipped["linux_other"] += 1
    return None


# ------------------------------------------------------------------------- e-mail
_URL = re.compile(r"https?://[^\s\"'<>)\]]+")


def read_mail(root: Path, rep: IngestReport) -> list[Event]:
    out = []
    files = [p for p in root.rglob("*") if p.is_file() and (p.suffix == ".eml" or p.parent.name in ("new", "cur"))]
    for p in files:
        try:
            msg = email.message_from_bytes(p.read_bytes(), policy=email.policy.default)
            ts = to_utc_naive(msg["Date"].datetime.isoformat()) if msg["Date"] else None
        except Exception:                                                  # malformed mail is data, not a crash
            rep.skipped["mail_unparseable"] += 1
            continue
        if ts is None:
            rep.skipped["mail_no_date"] += 1
            continue
        body_part = msg.get_body(preferencelist=("plain", "html"))
        body = body_part.get_content() if body_part else ""
        if body_part is not None and body_part.get_content_subtype() == "html":
            body = re.sub(r"<[^>]+>", " ", body)
        attachments = [a.get_filename() for a in msg.iter_attachments() if a.get_filename()]
        to = str(msg.get("To", ""))
        user = _user(re.sub(r".*<|>.*", "", to).split("@")[0]) if to else None
        details = {"from": str(msg.get("From", "")), "to": to, "subject": str(msg.get("Subject", ""))[:200],
                   "body": body[:4000], "urls": list(dict.fromkeys(_URL.findall(body)))[:10]}
        if attachments:
            details["attachments"] = attachments
        out.append(_ev(ts, "email", "email_delivered", user=user, details=details))
    rep.counts["email"] += len(out)
    return out


# --------------------------------------------------------------------------- files
def read_pe_features(path: Path, inv: Inventory, rep: IngestReport) -> list[Event]:
    """JSON lines written by testbed/scripts/extract_pe_features.py: EMBER raw features + metadata."""
    from .malware_ml import featurise
    out = []
    for ln in path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        r = json.loads(ln)
        raw = r.get("ember") or {}
        if not raw:
            rep.skipped["pe_no_ember_features"] += 1
            continue
        out.append(_ev(to_utc_naive(r["ts"]), "file", "file_written", user=_user(r.get("user")), host=r.get("host"),
                       details={"path": r.get("path"), "sha256": raw.get("sha256") or r.get("sha256"),
                                "capa_ttps": r.get("capa_ttps", [])},
                       features=featurise(raw)))
    rep.counts["file"] += len(out)
    return out


# ------------------------------------------------------------------- context feeds
def apply_change_tickets(events: list[Event], path: Path | None, rep: IngestReport):
    """Attach ITSM change-ticket context to host/auth events (a feed a real SOC has; not ground truth)."""
    if not path or not path.exists():
        return
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    windows = [(r["host"].lower(), to_utc_naive(r["start"]), to_utc_naive(r["end"]), r["ticket"]) for r in rows]
    for e in events:
        if e.modality in ("host", "auth") and e.host:
            t = datetime.fromisoformat(e.ts)
            for h, a, b, tk in windows:
                if e.host.lower() == h and a <= t <= b:
                    e.details["ticket"] = tk
                    rep.counts["ticket_context_attached"] += 1
                    break


def mark_first_time_logons(events: list[Event], baseline_hours: float):
    """Stateful auth context: first successful logon of a user to a host after a learning baseline."""
    auth = sorted((e for e in events if e.modality == "auth"), key=lambda e: e.ts)
    if not auth:
        return
    learn_until = datetime.fromisoformat(auth[0].ts) + timedelta(hours=baseline_hours)
    seen = set()
    for e in auth:
        if e.event_type != "login_success" or not e.user or not e.host:
            continue
        key = (e.user, e.host.lower())
        if key not in seen and datetime.fromisoformat(e.ts) > learn_until:
            e.details["first_time_host"] = True
        seen.add(key)


# ------------------------------------------------------------------------- loader
def load_lab(export_dir: Path, *, run_id: str = "LAB", baseline_hours: float = 2.0,
             flow_ts_format: str | None = None) -> tuple[list[Event], IngestReport]:
    from .detectors import models
    export_dir = Path(export_dir)
    rep, inv = IngestReport(), Inventory.load(export_dir / "inventory.json")
    if not inv.by_ip:
        rep.notes.append("no inventory.json: network/DNS events cannot be tied to host names")
    events: list[Event] = []
    wz = export_dir / "wazuh" / "archives.json"
    if wz.exists():
        events += read_wazuh(wz, inv, rep)
    flows = sorted((export_dir / "flows").glob("*.csv")) if (export_dir / "flows").exists() else []
    if flows:
        feats = models()["net"]["features"]
        for f in flows:
            events += read_flows(f, feats, inv, rep, flow_ts_format)
    dns = export_dir / "zeek" / "dns.log"
    if dns.exists():
        events += read_zeek_dns(dns, inv, rep)
    if (export_dir / "mail").exists():
        events += read_mail(export_dir / "mail", rep)
    pe = export_dir / "files" / "pe_features.jsonl"
    if pe.exists():
        events += read_pe_features(pe, inv, rep)
    apply_change_tickets(events, export_dir / "change_tickets.csv", rep)
    mark_first_time_logons(events, baseline_hours)
    events.sort(key=lambda e: e.ts)
    for n, e in enumerate(events, 1):
        e.event_id = f"{run_id}-{n:06d}"
        e.scenario_id = f"{run_id}-BG"
    for m in ("network", "email", "host", "auth", "file"):
        if not any(e.modality == m for e in events):
            rep.notes.append(f"no {m} events ingested")
    return events, rep
