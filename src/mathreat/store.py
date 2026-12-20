"""SQLite event store. Ground truth lives in a separate table so agents
that query `events` can never see labels."""
import sqlite3
from .schema import Event

DDL = """
CREATE TABLE IF NOT EXISTS events(
  event_id TEXT PRIMARY KEY, ts TEXT, modality TEXT, event_type TEXT,
  user TEXT, host TEXT, src_ip TEXT, dst_ip TEXT, details TEXT);
CREATE TABLE IF NOT EXISTS ground_truth(
  event_id TEXT PRIMARY KEY, scenario_id TEXT, is_malicious INT,
  chain_step INT, technique TEXT);
CREATE INDEX IF NOT EXISTS ix_ts ON events(ts);
"""
PUBLIC = ("event_id ts modality event_type user host src_ip dst_ip details").split()


def save(events: list[Event], path: str) -> None:
    con = sqlite3.connect(path)
    con.executescript(DDL)
    for e in events:
        r = e.to_row()
        con.execute(f"INSERT OR REPLACE INTO events VALUES({','.join('?'*len(PUBLIC))})",
                    [r[k] for k in PUBLIC])
        con.execute("INSERT OR REPLACE INTO ground_truth VALUES(?,?,?,?,?)",
                    (e.event_id, e.scenario_id, int(e.is_malicious), e.chain_step, e.technique))
    con.commit()
    con.close()
