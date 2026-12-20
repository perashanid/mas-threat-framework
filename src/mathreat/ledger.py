"""Append-only, replayable audit ledger (SQLite).

Every agent step (detector output summary, coordinator decision, LLM prompt and
response, tool call, validator verdict, planned response, analyst feedback) is
one row. Rows are hash-chained so tampering with history is detectable.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

DDL = """
CREATE TABLE IF NOT EXISTS ledger(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, run_id TEXT, incident TEXT, agent TEXT,
  action TEXT, payload TEXT, prev_hash TEXT, hash TEXT);
CREATE INDEX IF NOT EXISTS ix_run ON ledger(run_id, incident);
CREATE TABLE IF NOT EXISTS feedback(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, run_id TEXT, incident TEXT,
  decision TEXT, label INTEGER, comment TEXT, features TEXT);
"""


class Ledger:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(self.path, check_same_thread=False)
        self.con.executescript(DDL)
        self._lock = threading.Lock()

    def log(self, *, run_id: str, incident: str = "", agent: str, action: str, payload) -> None:
        with self._lock:
            row = self.con.execute("SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else "GENESIS"
            ts = datetime.now(timezone.utc).isoformat()
            body = json.dumps(payload, ensure_ascii=False, default=str, sort_keys=True)
            h = hashlib.sha256(f"{prev}|{ts}|{run_id}|{incident}|{agent}|{action}|{body}".encode()).hexdigest()
            self.con.execute("INSERT INTO ledger(ts,run_id,incident,agent,action,payload,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)",
                             (ts, run_id, incident, agent, action, body, prev, h))
            self.con.commit()

    def steps(self, run_id: str, incident: str | None = None) -> list[dict]:
        q, args = "SELECT seq,ts,incident,agent,action,payload FROM ledger WHERE run_id=?", [run_id]
        if incident is not None:
            q += " AND incident=?"; args.append(incident)
        return [{"seq": s, "ts": t, "incident": i, "agent": a, "action": ac, "payload": json.loads(p)}
                for s, t, i, a, ac, p in self.con.execute(q + " ORDER BY seq", args)]

    def verify_chain(self) -> bool:
        prev = "GENESIS"
        for ts, run, inc, ag, ac, body, p, h in self.con.execute(
                "SELECT ts,run_id,incident,agent,action,payload,prev_hash,hash FROM ledger ORDER BY seq"):
            if p != prev or hashlib.sha256(f"{prev}|{ts}|{run}|{inc}|{ag}|{ac}|{body}".encode()).hexdigest() != h:
                return False
            prev = h
        return True

    def add_feedback(self, run_id, incident, decision, label, comment="", features=None):
        with self._lock:
            self.con.execute("INSERT INTO feedback(ts,run_id,incident,decision,label,comment,features) VALUES(?,?,?,?,?,?,?)",
                             (datetime.now(timezone.utc).isoformat(), run_id, incident, decision, label, comment,
                              json.dumps(features or {})))
            self.con.commit()
        self.log(run_id=run_id, incident=incident, agent="analyst", action="feedback",
                 payload={"decision": decision, "label": label, "comment": comment})

    def feedback(self) -> list[dict]:
        return [{"run_id": r, "incident": i, "decision": d, "label": l, "comment": c, "features": json.loads(f)}
                for r, i, d, l, c, f in self.con.execute("SELECT run_id,incident,decision,label,comment,features FROM feedback")]
