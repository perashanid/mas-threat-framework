# XMA-SOC: Explainable Multi-Agent Framework for Multimodal Cyber Threat Detection and Investigation

A research prototype in which **specialist agents** analyse five telemetry modalities (network flows, e-mail,
PE files, host events, authentication logs), a **correlation agent** and a **coordinator agent** fuse their
findings into incidents, and **LLM agents** investigate, explain and propose responses. Every explanation is
**checked against the raw evidence** by a deterministic validator, and every step is written to a
hash-chained **audit ledger**.

* Full write-up: [`docs/report.md`](docs/report.md) · Verified references: [`docs/references.md`](docs/references.md)
* Demo script: [`docs/demo_script.md`](docs/demo_script.md) · Figures: `docs/figures/`

![architecture](docs/figures/fig1_architecture.png)

## Research questions
* **RQ1** Does cross-modal correlation + coordinated fusion detect multi-stage attacks better than single-modality detectors and SIEM-style score fusion, especially on benign look-alikes?
* **RQ2** Does the multi-agent pipeline beat a single LLM given all raw telemetry?
* **RQ3** How faithful are the generated explanations (share of claims grounded in cited evidence), and does a validator with a repair loop improve them?

## What is in the box
| Layer | Component | Implementation | Explanation |
|---|---|---|---|
| Specialists | Network agent | XGBoost on 77 CIC-IDS2017 flow features + periodicity / volume rules | SHAP per alert |
| | E-mail agent | TF-IDF + logistic regression + structural indicators | exact token contributions, LIME |
| | File agent | XGBoost on 79 named static PE features (EMBER2024 .NET, temporal split) | SHAP + capa ATT&CK tags |
| | Host agent | Sigma-style behavioural rules, ATT&CK-tagged | rule hits |
| | Auth agent | stateful rules (burst / slow brute force, success-after-failure, geo, first-time host) | rule hits |
| Fusion | Correlation agent | shared-entity graph, DNS domain→IP bridges, user-based hub suppression | incident entities |
| | Coordinator agent | logistic late fusion over named incident features, conflict detection, feedback recalibration | per-agent log-odds contributions |
| LLM | Investigation agent | Gemini + JSON tool protocol (`search_events`, `get_event`, `attack_lookup`, `explain_detection`) | timeline, ATT&CK mapping |
| | Explanation agent | evidence-cited report | claims → event IDs |
| | Evidence validator | deterministic: citation existence/scope, entity grounding, ATT&CK validity; repair loop | per-claim verdict |
| | Response planner | allowlisted actions, entity-scoped targets, confidence gate, analyst approval | policy reason |
| Ops | Audit ledger | SQLite, append-only, SHA-256 hash chain | replayable steps |
| | Dashboard | Streamlit | queue, report, timeline, SHAP/LIME, conflicts, approve/reject, feedback |
| Safety | Guardrails | PII pseudonymisation, sanitisation, untrusted-data wrapping, injection warnings | ablation `D_nodef` |

Orchestration uses **LangGraph**: a batch graph `detect → correlate → coordinate` and a per-incident graph
`investigate → explain → validate ⟲ explain → respond`.

## Data
Real per-modality records, synthetic cross-modal alignment (no public dataset aligns the modalities):

| Modality | Source | Licence / citation |
|---|---|---|
| Network | CIC-IDS2017 MachineLearningCSV (Tue, Fri-AM, Fri-PM-PortScan) via HF mirror `c01dsnap/CIC-IDS2017` | cite Sharafaldin et al., ICISSP 2018 |
| E-mail | Nazario phishing corpus 2023–2024; SpamAssassin easy/hard ham | CC-BY-4.0; Apache SpamAssassin |
| Files | EMBER2024 `Dot_Net_test` (12 weeks, 120k PE files) | Apache-2.0; Joyce et al. 2025 |
| CTI | MITRE ATT&CK Enterprise STIX bundle | MITRE terms of use |

Scenario events embed records drawn **only from each model's held-out test split**. The generator
(`src/mathreat/scenarios.py`) supplies 4 attack templates (phishing→lateral movement, attachment→ransomware,
SSH brute force→exfiltration, FTP brute force→web shell), 8 benign look-alike types (including a 4-stage
benign software install and an authorised scanner producing real PortScan flows), evasive variants
(jittered beacons, low-and-slow brute force) and prompt-injection variants.

## Setup and reproduction
```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt          # Windows; use .venv/bin on Linux/macOS
echo GEMINI_API_KEY=... > .env                          # only needed for the LLM configurations
# data (~0.6 GB): exact files listed in docs/report.md §4.1; place under data/raw/{cicids2017,email,ember}
python scripts/train_network.py      # CIC-IDS2017 XGBoost + SHAP      -> models/network_*
python scripts/train_email.py        # phishing LR + LIME stability    -> models/email_*
python scripts/train_malware.py      # EMBER2024 temporal split + SHAP -> models/malware_*
python scripts/run_experiments.py offline                       # A, B, D0, window sweep, feedback loop, XAI stability
python scripts/run_experiments.py llm --seeds 0 1 2 3 4 --configs D C
python scripts/run_experiments.py llm --seeds 0 1 2 --configs D_noval D_nocorr D_nocoord D_nodef
python scripts/run_experiments.py llm --seeds 0 1 2 --configs D --model gemini-3.1-flash-lite
python scripts/run_experiments.py stress                         # stress tier (all attacks evasive + injected), A/B/D0
python scripts/run_experiments.py llm --tier stress --seeds 200 201 202 --configs D C D_nodef D_noval
python scripts/run_experiments.py report && python scripts/make_figures.py
python scripts/build_docx.py                                     # docs/report.md -> docs/report.docx
python scripts/faithfulness_labeling.py export --n 40          # manual faithfulness study
.venv/Scripts/streamlit run app/dashboard.py
python -m pytest tests
```
LLM responses are cached in `data/llm_cache/`, so re-running reproduces the reported numbers without new API calls.

## Headline results
Full tables, CIs and discussion: `docs/report.md` (§6–7). The benchmark is semi-synthetic, so the numbers below are not production estimates.

| Config (standard tier) | Precision | Recall | F1 | Look-alike FPR | Items / window |
|---|---|---|---|---|---|
| A single detectors (10 seeds) | 0.88 | 1.00 | 0.94 | 0.20 | 125 alerts |
| B score fusion (10 seeds) | 1.00 | 0.70 | 0.82 | 0.00 | 3.9 |
| C one LLM, all raw data (5 seeds) | 1.00 | 0.80 | 0.88 | 0.00 | 4.4 |
| D0 agents, no LLM (10 seeds) | 1.00 | 1.00 | 1.00 | 0.00 | 5.1 |
| D full multi-agent (5 seeds) | 1.00 | 1.00 | 1.00 | 0.00 | 4.6 |

D's explanations: 99.5 % of claims grounded (0 hallucinated citations in 152 claims); ATT&CK technique recall 0.92 (C: 0.65); 11 % of events sent to the LLM.
Stress tier (every attack evasive and injected, 10 concurrent attacks): D still F1 1.00 (3 seeds), C recall 0.40 ± 0.36.
Removing correlation drops recall to 0.72; removing the coordinator drops precision to 0.82 and adds 62 % more LLM calls.

## Repository layout
```
src/mathreat/   schema, scenarios, detectors, email_ml, malware_ml, network_ml, correlation, coordinator,
                llm, security, agents, pipeline (LangGraph), config_c, ledger, evaluation, runplan, lab_ingest/labels/eval
scripts/        training, experiments, figures, faithfulness labelling, run_lab
app/            dashboard.py (analyst console), simulator.py (Scenario Lab)
tests/          unit + integration tests (a fake LLM drives the LangGraph repair loop; lab ingest/labels; run-plan)
testbed/        isolated attack-simulation lab (Vagrant/VirtualBox, Wazuh, Zeek, Atomic Red Team, Caldera)
docs/           report, references, demo script, figures
results/        per-run JSON, summary.json, ledger.db
```

## Scenario Lab console
```bash
.venv/Scripts/streamlit run app/simulator.py
```
An interactive console to **author** an adversary scenario (attack chains, benign look-alikes, prompt-injection
and evasion rates, correlation window), **run** it through the detection pipeline, **inspect** it end to end
(event timeline, per-detector alerts, correlated incidents, per-agent fusion contributions, conflicts, and the
LLM investigation with its validator), and **score** it against ground truth with the benchmark's metrics. It
drives the project's own simulation and the detectors — it launches no attacks. From any scenario it exports a
Markdown **run-plan** mapping the attacks to ATT&CK techniques and the tool to emulate each with, for manual
execution in the isolated lab.

## Lab testbed (real telemetry)
`testbed/` defines an isolated virtual lab. Attacks are executed through the established frameworks' own
interfaces — Atomic Red Team and MITRE Caldera's web UI — not by this project; real logs are collected
(Wazuh/Sysmon/auditd, Zeek, CICFlowMeter, postfix). `scripts/run_lab.py` scores the pipeline against the
frameworks' execution logs, using the same metrics as the benchmark. See `testbed/README.md` for the safety
rules, bring-up and run procedure. A first real run on a live lab host is reported in
`docs/lab_evaluation.md` (and report §6.10): real SSH brute-force and a multi-stage auth+host attack were
collected, ingested, detected and correlated; the run exposed a real ingestion bug (now fixed and
regression-tested) and a coordinator domain-shift, and the human-in-the-loop feedback loop confirmed the
attack (0.346 → 0.854). A full multi-host, all-modality run remains future work.

## Ethics and scope
All attack activity is simulated; no system was attacked and no real victim data is used. E-mail texts come
from public research corpora and are pseudonymised before any external LLM call. The response planner never
executes actions. Read the limitations section of the report before re-using any number.
