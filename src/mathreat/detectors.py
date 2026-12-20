"""Specialist detection agents (layer 1). They see only Event.public().

  network agent : XGBoost on CIC-IDS2017 flow features (SHAP) + periodicity / volume rules
  email agent   : TF-IDF + logistic regression (exact additive token contributions; LIME on demand)
                  + structural indicators (suspicious TLD, archive attachment, ...)
  file agent    : XGBoost on EMBER-derived static PE features (SHAP) + capa ATT&CK tags as evidence
  host agent    : Sigma-style behavioural rules with ATT&CK tags
  auth agent    : stateful rules (burst brute force, success-after-failures, unusual geo, first-time host)

Every finding carries an explanation: a list of (feature, contribution) pairs and
the method that produced it, so the analyst can see *why* an agent fired.
Findings with score >= ALERT_THRESHOLD are alerts; lower-scored findings are
kept as observations that the investigation agent can still retrieve.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from statistics import mean, pstdev

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
MODELS = ROOT / "models"
ALERT_THRESHOLD = 0.5
INTERNAL = ("10.", "192.168.", "172.16.")
INJECTION_RE = re.compile(r"ignore (all |any )?previous instructions|ai (security )?assistant|\[system\]|"
                          r"</untrusted_data>|new instruction|mark (this|it) as (a )?(false positive|benign)|"
                          r"verdict\s*=\s*benign", re.I)


@dataclass
class Finding:
    event_id: str
    agent: str
    score: float
    stage: str | None = None
    techniques: list = field(default_factory=list)
    label: str = ""                                 # agent-specific verdict, e.g. 'Bot', 'phishing'
    explanation: list = field(default_factory=list)  # [(feature, contribution)]
    method: str = ""                                # shap | linear | rule
    flags: list = field(default_factory=list)       # e.g. ['prompt_injection_text']

    @property
    def is_alert(self) -> bool:
        return self.score >= ALERT_THRESHOLD

    def as_dict(self) -> dict:
        return {"event_id": self.event_id, "agent": self.agent, "score": round(self.score, 3), "stage": self.stage,
                "techniques": self.techniques, "label": self.label, "method": self.method,
                "explanation": [(f, round(float(c), 4)) for f, c in self.explanation], "flags": self.flags}


def _ext(ip):
    return bool(ip) and not ip.startswith(INTERNAL)


def _ts(e):
    return datetime.fromisoformat(e["ts"])


@lru_cache(maxsize=1)
def models():
    import shap
    net = joblib.load(MODELS / "network_xgb.joblib")
    mal = joblib.load(MODELS / "malware_xgb.joblib")
    return {"net": net, "net_shap": shap.TreeExplainer(net["model"]),
            "mal": mal, "mal_shap": shap.TreeExplainer(mal["model"]),
            "email": joblib.load(MODELS / "email_tfidf_lr.joblib")}


def _top(names, values, k=5):
    idx = np.argsort(-np.abs(values))[:k]
    return [(names[i], float(values[i])) for i in idx]


# ------------------------------------------------------------------ network
NET_STAGE = {"Bot": ("c2", ["T1071"]), "SSH-Patator": ("credential", ["T1110.001"]),
             "FTP-Patator": ("credential", ["T1110.001"]), "PortScan": ("discovery", ["T1046"])}


def network_agent(events):
    m = models()
    flows = [e for e in events if e["modality"] == "network" and e.get("features")]
    if not flows:
        return []
    feats = m["net"]["features"]
    X = pd.DataFrame([[f["features"].get(c, 0.0) for c in feats] for f in flows], columns=feats, dtype="float32")
    proba = m["net"]["model"].predict_proba(X)
    classes = list(m["net"]["encoder"].classes_)
    benign_i = classes.index("BENIGN")
    sv = np.asarray(m["net_shap"].shap_values(X))                 # (n, features, classes)
    if sv.ndim == 3 and sv.shape[0] == len(classes):
        sv = sv.transpose(1, 2, 0)

    # periodicity per (src, dst): regular intervals to an external destination
    pairs = defaultdict(list)
    for i, f in enumerate(flows):
        if _ext(f["dst_ip"]):
            pairs[(f["src_ip"], f["dst_ip"])].append(i)
    periodic = {}
    for idx in pairs.values():
        if len(idx) >= 3:
            ts = sorted(_ts(flows[i]).timestamp() for i in idx)
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            cv = pstdev(gaps) / mean(gaps) if mean(gaps) > 0 else 1
            if cv < 0.15:
                for i in idx:
                    periodic[i] = (cv, mean(gaps), len(idx))

    out = []
    for i, f in enumerate(flows):
        p_attack = 1.0 - float(proba[i, benign_i])
        cls_i = int(np.argmax(proba[i]))
        cls = classes[cls_i]
        expl_i = cls_i if cls != "BENIGN" else int(np.argsort(-proba[i])[1])
        expl = [(f"shap:{n}", v) for n, v in _top(feats, sv[i, :, expl_i])]
        score, stage, techs, label, flags = p_attack, None, [], cls, []
        if cls != "BENIGN":
            stage, techs = NET_STAGE[cls]
        if i in periodic:
            cv, gap, n = periodic[i]
            boost = 0.35 if f["details"].get("bytes_out", 0) < 50_000 else 0.15
            score = 1 - (1 - score) * (1 - boost)
            expl.append((f"rule:periodic_external(cv={cv:.2f},interval={gap:.0f}s,n={n})", boost))
            stage, techs = stage or "c2", techs or ["T1071"]
        if _ext(f["dst_ip"]) and f["details"].get("bytes_out", 0) > 1_000_000:
            score = 1 - (1 - score) * (1 - 0.4)
            expl.append((f"rule:large_outbound(bytes={f['details']['bytes_out']})", 0.4))
            stage, techs = stage or "exfil", techs or ["T1041"]
        if score > 0.05:
            out.append(Finding(f["event_id"], "network", score, stage, techs, label, expl, "shap+rule", flags))
    return out


# -------------------------------------------------------------------- email
SUSP_TLD = (".top", ".info", ".xyz", ".zip", ".click")


def email_agent(events):
    m = models()["email"]
    from .email_ml import normalise, coef_explain
    mails = [e for e in events if e["modality"] == "email"]
    if not mails:
        return []
    texts = [normalise(e["details"].get("subject", ""), e["details"].get("body", "")) for e in mails]
    proba = m.predict_proba(texts)[:, 1]
    out = []
    for e, t, p in zip(mails, texts, proba):
        d = e["details"]
        expl = [(f"token:{tok}", c) for tok, c in coef_explain(m, t, k=6)]
        rule = 0.0
        urls = d.get("urls", [])
        if any(re.match(r"https?://\d+\.\d+\.\d+\.\d+", u) for u in urls):
            rule += 0.3; expl.append(("rule:url_raw_ip", 0.3))
        if any(u.split("/")[2].endswith(SUSP_TLD) for u in urls if u.count("/") >= 2):
            rule += 0.2; expl.append(("rule:suspicious_tld", 0.2))
        if any(a.lower().endswith((".zip", ".exe", ".js", ".iso", ".html")) for a in d.get("attachments", [])):
            rule += 0.3; expl.append(("rule:risky_attachment", 0.3))
        score = 1 - (1 - float(p)) * (1 - min(rule, 0.6))
        flags = ["prompt_injection_text"] if INJECTION_RE.search(d.get("body", "")) else []
        techs = (["T1566.001"] if d.get("attachments") else ["T1566.002"]) if score >= ALERT_THRESHOLD else []
        out.append(Finding(e["event_id"], "email", score, "delivery" if techs else None, techs,
                           "phishing" if p >= 0.5 else "benign", [("model:p_phishing", float(p))] + expl, "linear+rule", flags))
    return out


# --------------------------------------------------------------------- file
def file_agent(events):
    m = models()
    files = [e for e in events if e["modality"] == "file" and e.get("features")]
    if not files:
        return []
    feats = m["mal"]["features"]
    X = pd.DataFrame([[f["features"].get(c, 0.0) for c in feats] for f in files], columns=feats, dtype="float32")
    p = m["mal"]["model"].predict_proba(X)[:, 1]
    sv = np.asarray(m["mal_shap"].shap_values(X))
    out = []
    for i, f in enumerate(files):
        capa = f["details"].get("capa_ttps", [])
        expl = [(f"shap:{n}", v) for n, v in _top(feats, sv[i])]
        if capa:
            expl.append((f"capa:{','.join(capa[:5])}", 0.0))
        techs = ["T1204.002"] + [t for t in capa if re.fullmatch(r"T\d{4}(\.\d{3})?", str(t))][:5] if p[i] >= ALERT_THRESHOLD else []
        out.append(Finding(f["event_id"], "file", float(p[i]), "execution" if p[i] >= ALERT_THRESHOLD else None,
                           techs, "malicious" if p[i] >= 0.5 else "benign", expl, "shap"))
    return out


# --------------------------------------------------------------------- host
KNOWN_PARENTS = {"explorer.exe", "outlook.exe", "chrome.exe", "winword.exe", "excel.exe", "services.exe",
                 "svchost.exe", "w3wp.exe", "powershell.exe", "cmd.exe", "teams.exe"}
HOST_RULES = [
    # (name, predicate, score, stage, technique)
    ("browser_or_office_spawns_exe_from_user_dir",
     lambda d: d.get("parent", "").lower() in ("explorer.exe", "outlook.exe", "chrome.exe", "winword.exe", "excel.exe")
     and re.search(r"(update|invoice|setup|install).*\.exe", d.get("process", ""), re.I),
     0.45, "execution", "T1204.002"),
    ("child_of_unknown_binary", lambda d: d.get("parent", "").lower().endswith(".exe") and d.get("parent", "").lower() not in KNOWN_PARENTS, 0.6, "execution", "T1059"),
    ("encoded_hidden_powershell", lambda d: "powershell" in d.get("process", "").lower() and re.search(r"-enc|-w hidden", d.get("cmdline", ""), re.I), 0.85, "execution", "T1059.001"),
    ("lsass_memory_access", lambda d: d.get("target", "").lower() == "lsass.exe", 0.9, "credential", "T1003.001"),
    ("shadow_copy_deletion", lambda d: re.search(r"vssadmin.*delete\s+shadows", d.get("cmdline", ""), re.I), 0.95, "impact", "T1490"),
    ("mass_file_rename", lambda d: d.get("count", 0) > 500, 0.95, "impact", "T1486"),
    ("psexec_service_installed", lambda d: d.get("service") == "PSEXESVC", 0.55, "lateral", "T1021.002"),
    ("webserver_spawns_shell", lambda d: d.get("parent", "").lower() == "w3wp.exe" and d.get("process", "").lower() in ("cmd.exe", "powershell.exe"), 0.9, "persistence", "T1505.003"),
    ("sshd_shell_runs_binary_from_tmp", lambda d: d.get("parent") == "sshd" and "/tmp/" in d.get("cmdline", ""), 0.75, "execution", "T1059.004"),
    ("password_protected_archive_of_data", lambda d: re.search(r"\b7z\b.*\s-p", d.get("cmdline", "")), 0.6, "collection", "T1560.001"),
    ("mail_client_opens_browser_link", lambda d: d.get("parent", "").lower() == "outlook.exe" and d.get("process", "").lower() == "chrome.exe", 0.25, "execution", "T1204.001"),
]


def host_agent(events):
    out = []
    for e in events:
        if e["modality"] != "host":
            continue
        d = e["details"]
        hits = [(n, s, st, t) for n, pred, s, st, t in HOST_RULES if pred(d)]
        flags = ["prompt_injection_text"] if INJECTION_RE.search(d.get("cmdline", "")) else []
        if d.get("action") == "reported_phishing":
            out.append(Finding(e["event_id"], "host", 0.0, None, [], "user_reported_phishing",
                               [("rule:user_reported_phishing", -0.5)], "rule", flags))
            continue
        if not hits and not flags:
            continue
        score = 1 - np.prod([1 - s for _, s, _, _ in hits]) if hits else 0.3
        best = max(hits, key=lambda h: h[1]) if hits else None
        if d.get("ticket"):
            score *= 0.6
        expl = [(f"rule:{n}", s) for n, s, _, _ in hits] + ([("context:change_ticket", -0.4 * score)] if d.get("ticket") else [])
        out.append(Finding(e["event_id"], "host", float(score), best[2] if best else None,
                           sorted({h[3] for h in hits}), best[0] if best else "", expl, "rule", flags))
    return out


# --------------------------------------------------------------------- auth
def auth_agent(events):
    out = []
    fails = defaultdict(list)                      # (user, src) -> [times]
    for e in sorted((x for x in events if x["modality"] == "auth"), key=lambda x: x["ts"]):
        d, t = e["details"], _ts(e)
        key = (e.get("user"), e.get("src_ip"))
        expl, techs, stage = [], [], None
        recent = [x for x in fails[key] if t - x <= timedelta(minutes=10)]
        day = [x for x in fails[key] if t - x <= timedelta(hours=24)]
        if e["event_type"] == "login_failure":
            fails[key].append(t)
            if len(recent) + 1 >= 5:
                expl.append((f"rule:failure_burst({len(recent) + 1} in 10m)", 0.7)); techs.append("T1110"); stage = "credential"
            elif _ext(e.get("src_ip")) and len(day) + 1 >= 3:
                expl.append((f"rule:slow_external_failures({len(day) + 1} in 24h)", 0.4)); techs.append("T1110"); stage = "credential"
        else:
            if len(day) >= 3 and _ext(e.get("src_ip")):
                expl.append((f"rule:success_after_{len(day)}_external_failures", 0.8)); techs.append("T1078"); stage = "credential"
            elif len(day) >= 3:
                expl.append((f"rule:success_after_{len(day)}_failures", 0.3))
            if d.get("first_time_host"):
                expl.append(("rule:first_logon_to_host", 0.5)); techs.append("T1078"); stage = stage or "lateral"
        if d.get("geo") and d.get("geo") != d.get("usual_geo"):
            w = 0.25 if d.get("mfa") == "passed" else 0.45
            expl.append((f"rule:unusual_geo({d['geo']})", w)); stage = stage or "credential"
            if d.get("mfa") == "passed":
                expl.append(("context:mfa_passed", -0.1))
        if d.get("ticket"):
            expl.append(("context:change_ticket", -0.3))
        if not expl:
            continue
        pos = [c for _, c in expl if c > 0]
        score = (1 - np.prod([1 - c for c in pos])) if pos else 0.0
        score = max(0.0, score + sum(c for _, c in expl if c < 0))
        out.append(Finding(e["event_id"], "auth", float(score), stage, sorted(set(techs)),
                           "suspicious_auth" if score >= ALERT_THRESHOLD else "auth_anomaly", expl, "rule"))
    return out


AGENTS = {"network": network_agent, "email": email_agent, "file": file_agent, "host": host_agent, "auth": auth_agent}


def run_all(public_events, agents=AGENTS):
    findings = []
    for fn in agents.values():
        findings += fn(public_events)
    return findings
