import sys, json, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from mathreat.scenarios import generate
from mathreat.store import save

out = pathlib.Path(__file__).resolve().parents[1] / "data"
ev = generate()
db = out / "events.db"
db.unlink(missing_ok=True)
save(ev, str(db))
truth = {}
for e in ev:
    if e.is_malicious:
        truth.setdefault(e.scenario_id, []).append(
            {"event_id": e.event_id, "step": e.chain_step, "technique": e.technique})
(out / "ground_truth.json").write_text(json.dumps(truth, indent=1))
print(f"{len(ev)} events, {len(truth)} attack incidents -> {db}")
