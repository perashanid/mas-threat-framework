"""Compare Config A (single-modality alerts) vs Config D-lite (correlated
incidents) on the semi-synthetic scenarios. No LLM involved yet."""
import sys, pathlib
from collections import Counter
from datetime import timedelta
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from mathreat.scenarios import generate
from mathreat.detectors import run_all
from mathreat.correlation import correlate


def evaluate(seed=7, window_h=2.0, verbose=True):
    ev = generate(seed)
    truth = {e.event_id: e for e in ev}
    pub = [e.public() for e in ev]
    by_id = {p["event_id"]: p for p in pub}
    alerts = run_all(pub)
    attacks = {e.scenario_id for e in ev if e.is_malicious}

    # --- per-detector, event level ---
    det_rows = []
    for det in ("email", "host", "auth", "network"):
        al = [a for a in alerts if a.detector == det]
        tp = sum(truth[a.event_id].is_malicious for a in al)
        mod = {"email": "email", "host": "host", "auth": "auth", "network": "network"}[det]
        pos = sum(e.is_malicious and e.modality == mod for e in ev)
        det_rows.append((det, len(al), tp / len(al) if al else 0, tp / pos if pos else 0))

    # --- Config A: every alert goes to the analyst ---
    a_fp = sum(not truth[a.event_id].is_malicious for a in alerts)
    a_detected = {truth[a.event_id].scenario_id for a in alerts if truth[a.event_id].is_malicious}

    # --- Config D-lite: correlated incidents ---
    inc = correlate(alerts, by_id, timedelta(hours=window_h))
    flagged = [i for i in inc if i["is_attack"]]
    fp_inc = [i for i in flagged if not any(truth[a.event_id].is_malicious for a in i["alerts"])]
    detected, purity, completeness = set(), [], []
    for i in flagged:
        sids = Counter(truth[a.event_id].scenario_id for a in i["alerts"] if truth[a.event_id].is_malicious)
        if sids:
            sid, n = sids.most_common(1)[0]
            detected.add(sid)
            purity.append(n / len(i["alerts"]))
    for sid in attacks:
        chain = [a for a in alerts if truth[a.event_id].scenario_id == sid]
        best = max((sum(truth[a.event_id].scenario_id == sid for a in i["alerts"]) for i in inc), default=0)
        completeness.append(best / len(chain) if chain else 0)

    res = {
        "A_alerts": len(alerts), "A_fp_alerts": a_fp, "A_recall": len(a_detected) / len(attacks),
        "D_incidents": len(inc), "D_flagged": len(flagged), "D_fp_incidents": len(fp_inc),
        "D_recall": len(detected) / len(attacks),
        "D_purity": sum(purity) / len(purity) if purity else 0,
        "D_completeness": sum(completeness) / len(completeness),
    }
    if verbose:
        print(f"seed={seed} window={window_h}h  events={len(ev)}  attack scenarios={len(attacks)}\n")
        print(f"{'detector':10}{'alerts':>8}{'precision':>11}{'recall':>8}")
        for d, n, p, r in det_rows:
            print(f"{d:10}{n:>8}{p:>11.2f}{r:>8.2f}")
        print(f"\nConfig A (raw alerts): {res['A_alerts']} alerts, {res['A_fp_alerts']} false-positive alerts, "
              f"scenario recall {res['A_recall']:.2f}")
        print(f"Config D (correlated): {res['D_incidents']} incidents, {res['D_flagged']} flagged as attack, "
              f"{res['D_fp_incidents']} FP incidents, scenario recall {res['D_recall']:.2f}, "
              f"purity {res['D_purity']:.2f}, completeness {res['D_completeness']:.2f}")
    return res


if __name__ == "__main__":
    evaluate()
    print("\nWindow sensitivity (seed 7):")
    print(f"{'window_h':>9}{'flagged':>9}{'fp_inc':>8}{'recall':>8}{'purity':>8}{'complete':>10}")
    for w in (0.25, 0.5, 1, 2, 6):
        r = evaluate(window_h=w, verbose=False)
        print(f"{w:>9}{r['D_flagged']:>9}{r['D_fp_incidents']:>8}{r['D_recall']:>8.2f}{r['D_purity']:>8.2f}{r['D_completeness']:>10.2f}")
