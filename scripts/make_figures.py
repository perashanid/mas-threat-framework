"""Generate report figures into docs/figures/ from results/ and models/."""
from __future__ import annotations

import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
RES, MOD = ROOT / "results", ROOT / "models"

# validated categorical palette (fixed order) + neutral inks
S = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "legend.frameon": False, "savefig.dpi": 200, "savefig.bbox": "tight"})


def jload(p):
    p = pathlib.Path(p)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def bars(ax, groups, series, values, errs=None, fmt="{:.2f}", ylim=(0, 1.08)):
    n = len(series)
    w = 0.8 / n
    for k, name in enumerate(series):
        xs = [g + (k - (n - 1) / 2) * w for g in range(len(groups))]
        vals = [values[name][g] for g in range(len(groups))]
        e = [errs[name][g] for g in range(len(groups))] if errs else None
        ax.bar(xs, vals, w * 0.92, color=S[k], label=name, yerr=e, ecolor=INK2, capsize=2, error_kw={"lw": 0.8})
        for x, v in zip(xs, vals):
            if v == v:
                ax.text(x, v + 0.015, fmt.format(v), ha="center", va="bottom", fontsize=6.5, color=INK)
    ax.set_xticks(range(len(groups)), groups)
    ax.set_ylim(*ylim)
    ax.grid(axis="x", visible=False)
    ax.legend(ncol=n, loc="upper left", bbox_to_anchor=(0, 1.13), fontsize=8)


# ---------------------------------------------------------------- 1 architecture
def architecture():
    fig, ax = plt.subplots(figsize=(10, 5.4))
    ax.set_xlim(0, 107); ax.set_ylim(0, 60); ax.axis("off")

    def box(x, y, w, h, text, c, sub=""):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2", fc=c + "22", ec=c, lw=1.2))
        ax.text(x + w / 2, y + h / 2 + (1.3 if sub else 0), text, ha="center", va="center", fontsize=8.5, color=INK, weight="bold")
        if sub:
            ax.text(x + w / 2, y + h / 2 - 1.8, sub, ha="center", va="center", fontsize=6.6, color=INK2)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", (x2, y2), (x1, y1), arrowprops=dict(arrowstyle="-|>", color=INK2, lw=0.9))

    srcs = [("Network flows", "CIC-IDS2017"), ("E-mail", "phishing + ham corpora"), ("Files (PE)", "EMBER2024"),
            ("Host events", "process / service"), ("Auth logs", "logon / VPN")]
    agents = [("Network agent", "XGBoost + SHAP\n+ periodicity rules"), ("E-mail agent", "TF-IDF LR + LIME\n+ indicators"),
              ("File agent", "XGBoost + SHAP\n+ capa ATT&CK"), ("Host agent", "Sigma-style rules"), ("Auth agent", "stateful rules")]
    for k, ((s, ss), (a, aa)) in enumerate(zip(srcs, agents)):
        y = 50 - k * 10.5
        box(1, y, 14, 7, s, S[0], ss)
        box(21, y, 16, 7, a, S[1], aa)
        arrow(15.6, y + 3.5, 20.6, y + 3.5)
        arrow(37.6, y + 3.5, 42.4, 30)
    box(42, 25, 17, 10, "Correlation agent", S[2], "entity graph + DNS\nbridges · hub suppression")
    box(62, 25, 17, 10, "Coordinator agent", S[3], "late fusion · agent\ncontributions · conflicts")
    arrow(59.6, 30, 61.6, 30)
    box(62, 44, 17, 8, "Triage filter", INK2, "P(attack) ≥ 0.15 → LLM")
    arrow(70.5, 35.6, 70.5, 43.6)
    box(83, 47, 20, 7, "Investigation agent", S[4], "LLM + tools (search, ATT&CK)")
    box(83, 37.5, 20, 7, "Explanation agent", S[4], "claims must cite event IDs")
    box(83, 28, 20, 7, "Evidence validator", S[5], "deterministic · repair loop")
    box(83, 18.5, 20, 7, "Response planner", S[4], "allowlist · approval gate")
    arrow(79.6, 48, 82.6, 50.5)
    for y in (46.4, 36.9, 27.4):
        arrow(93, y, 93, y - 1.6)
    ax.annotate("", (104.2, 41), (104.2, 31.5), arrowprops=dict(arrowstyle="-|>", color=S[5], lw=0.9, connectionstyle="arc3,rad=0.5"))
    ax.text(103.5, 43.2, "repair", fontsize=6.5, color=S[5], ha="left")
    box(42, 3, 37, 8, "Analyst dashboard", S[6], "verdict · evidence · SHAP/LIME · approve/reject")
    box(83, 3, 20, 8, "Audit ledger", S[7], "hash-chained, replayable")
    arrow(93, 17.9, 93, 11.6); arrow(82.6, 7, 79.6, 7)
    ax.annotate("", (70.5, 24.4), (64, 11.6), arrowprops=dict(arrowstyle="-|>", color=S[6], lw=0.9, ls="--"))
    ax.text(53, 17.5, "feedback →\nrecalibration", fontsize=6.5, color=S[6])
    ax.text(1, 58.5, "Security guardrails on every LLM call: PII pseudonymisation · input sanitisation · "
            "untrusted-data wrapping · injection warnings", fontsize=7, color=INK2)
    fig.savefig(OUT / "fig1_architecture.png"); plt.close(fig)


# ------------------------------------------------------------- 2 detectors (real data)
def detectors():
    names = [("Network\nCIC-IDS2017", "network_metrics.json"), ("E-mail\nNazario+SA", "email_metrics.json"),
             ("Malware\nEMBER2024 (temporal)", "malware_metrics.json")]
    vals = {k: [] for k in ("precision", "recall", "f1", "fpr")}
    for _, f in names:
        m = jload(MOD / f)["binary"]
        for k in vals:
            vals[k].append(m[k])
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    bars(ax, [n for n, _ in names], ["precision", "recall", "f1", "fpr"], vals, fmt="{:.3f}")
    ax.set_ylabel("score (held-out test split)")
    fig.savefig(OUT / "fig2_detectors_real_data.png"); plt.close(fig)


# ----------------------------------------------------------------- 3 configs
def configs():
    s = jload(RES / "summary.json")
    if not s:
        return
    L = s.get("llm", {})
    tiers = [("Standard tier (seeds 0–9; LLM configs 0–4)", {**{k: s.get(k) for k in ("A", "B", "D0")}, "C": L.get("C"), "D": L.get("D")}),
             ("Stress tier: all attacks evasive + injected (seeds 200–209; LLM configs: seeds 200–202)",
              {**(s.get("stress") or {}), "C": L.get("stress_C"), "D": L.get("stress_D")})]
    order = [("A", "A: single\ndetectors"), ("B", "B: score\nfusion"), ("C", "C: one LLM,\nraw data"),
             ("D0", "D0: agents,\nno LLM"), ("D", "D: full\nmulti-agent")]
    metrics = ["precision", "recall", "f1", "benign_fpr"]
    fig, axes = plt.subplots(2, 1, figsize=(8.2, 6.6))
    for ax, (title, src) in zip(axes, tiers):
        cols = [(k, n) for k, n in order if src.get(k)]
        vals = {m: [src[k][m]["mean"] if src[k].get(m) else float("nan") for k, _ in cols] for m in metrics}
        errs = {m: [src[k][m]["std"] if src[k].get(m) else 0 for k, _ in cols] for m in metrics}
        bars(ax, [n for _, n in cols], metrics, vals, errs)
        ax.set_title(title, fontsize=9, color=INK, loc="left", pad=22)
        ax.set_ylabel("mean ± sd over seeds")
    fig.tight_layout(); fig.savefig(OUT / "fig3_configurations.png"); plt.close(fig)


def purity():
    s = jload(RES / "summary.json")
    if not s:
        return
    L = s.get("llm", {})
    rows = [(n, L[k]) for k, n in (("D", "standard"), ("stress_D", "stress")) if L.get(k) and L[k].get("purity_before")]
    if not rows:
        return
    vals = {"before investigation": [r["purity_before"]["mean"] for _, r in rows],
            "after pruning": [r["purity_after"]["mean"] for _, r in rows]}
    fig, ax = plt.subplots(figsize=(4.8, 3.1))
    bars(ax, [n for n, _ in rows], list(vals), vals)
    ax.set_ylabel("incident purity (attack incidents)")
    fig.savefig(OUT / "fig8_purity_pruning.png"); plt.close(fig)


# --------------------------------------------------------- 4 window sensitivity
def window():
    w = jload(RES / "raw" / "offline_window.json")
    if not w:
        return
    xs = sorted(w, key=float)
    fig, ax = plt.subplots(figsize=(5.6, 3.2))
    for k, m in enumerate(["f1", "purity", "completeness", "ari"]):
        ys = [w[x][m] for x in xs]
        ax.plot([float(x) for x in xs], ys, color=S[k], lw=2, marker="o", ms=4, label=m)
        ax.text(float(xs[-1]) * 1.04, ys[-1], m, color=INK2, fontsize=7, va="center")
    ax.set_xscale("log"); ax.set_xticks([float(x) for x in xs], xs)
    ax.set_xlabel("correlation time window (hours)"); ax.set_ylabel("score")
    ax.legend(ncol=4, loc="upper left", bbox_to_anchor=(0, 1.15), fontsize=8)
    fig.savefig(OUT / "fig4_window_sensitivity.png"); plt.close(fig)


# ---------------------------------------------------------------- 5 feedback
def feedback():
    f = jload(RES / "raw" / "offline_feedback.json")
    if not f:
        return
    ks = sorted(f, key=int)
    m = [f[k]["f1_mean"] for k in ks]; sd = [f[k]["f1_std"] for k in ks]
    fig, ax = plt.subplots(figsize=(4.8, 3))
    ax.errorbar([int(k) for k in ks], m, yerr=sd, color=S[0], lw=2, marker="o", ms=4, capsize=3, ecolor=INK2)
    for k, v in zip(ks, m):
        ax.text(int(k), v + 0.012, f"{v:.2f}", ha="center", fontsize=7, color=INK)
    ax.set_xlabel("analyst-labelled incidents added"); ax.set_ylabel("test F1 (coordinator only)")
    ax.set_title("Coordinator F1 vs. analyst feedback", fontsize=9, color=INK, loc="left")
    fig.savefig(OUT / "fig5_feedback_loop.png"); plt.close(fig)


# ---------------------------------------------------------------- 6 SHAP global
def shap_global():
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    for ax, (title, f, key) in zip(axes, [("Network (CIC-IDS2017)", "network_metrics.json", "shap_top15"),
                                          ("Malware (EMBER2024 .NET)", "malware_metrics.json", "shap_top15")]):
        top = jload(MOD / f)[key][:10][::-1]
        ax.barh([t[0] for t in top], [t[1] for t in top], color=S[0], height=0.6)
        ax.set_title(title, fontsize=9, color=INK, loc="left"); ax.set_xlabel("mean |SHAP|")
        ax.grid(axis="y", visible=False); ax.tick_params(axis="y", labelsize=7)
    fig.tight_layout(); fig.savefig(OUT / "fig6_shap_global.png"); plt.close(fig)


# ---------------------------------------------------------------- 7 ablations
def ablations():
    s = jload(RES / "summary.json")
    if not s or not s.get("llm"):
        return
    names = [("D", "full"), ("D_noval", "− validator"), ("D_nocorr", "− correlation"), ("D_nocoord", "− coordinator"),
             ("D_nodef", "− injection defence"), ("D@gemini-3.1-flash-lite", "LLM swap")]
    names = [(k, n) for k, n in names if k in s["llm"]]
    L = s["llm"]
    vals = {"F1": [L[k]["f1"]["mean"] for k, _ in names],
            "faithfulness": [L[k]["faithfulness_final"]["mean"] if L[k].get("faithfulness_final") else float("nan") for k, _ in names],
            "ATT&CK recall": [L[k]["tech_recall"]["mean"] if L[k].get("tech_recall") else float("nan") for k, _ in names]}
    fig, ax = plt.subplots(figsize=(8, 3.4))
    bars(ax, [n for _, n in names], list(vals), vals)
    ax.set_ylabel("mean over seeds 0–2")
    fig.savefig(OUT / "fig7_ablations.png"); plt.close(fig)


if __name__ == "__main__":
    for f in (architecture, detectors, configs, window, shap_global, ablations, purity):
        f()
    print("figures:", sorted(p.name for p in OUT.glob("*.png")))
