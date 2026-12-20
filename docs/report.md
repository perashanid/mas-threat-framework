# Explainable Multi-Agent AI Framework for Multimodal Cyber Threat Detection and Investigation

*Final project report — prototype "XMA-SOC". All numbers in this report are produced by the code in this
repository (`scripts/run_experiments.py`, `results/summary.json`); LLM responses are cached so they can be
reproduced exactly.*

## Abstract

Multi-stage intrusions leave weak, scattered traces across e-mail, endpoints, authentication systems and the
network, while security tools usually analyse each source in isolation and present verdicts analysts cannot
verify. We present XMA-SOC, an open, reproducible multi-agent framework in which five specialist agents
(network, e-mail, file, host, authentication) produce explained findings, a correlation agent and a
coordinator agent fuse them into incidents with per-agent contribution scores and explicit conflict records,
and large-language-model (LLM) agents investigate, explain and propose responses under a deterministic
evidence validator, prompt-injection guardrails and a hash-chained audit ledger. Because no public dataset
aligns these modalities, we contribute a semi-synthetic benchmark that embeds *real* held-out records from
CIC-IDS2017, the Nazario phishing corpus, SpamAssassin and EMBER2024 into scripted ATT&CK-based attack chains,
benign look-alikes, evasive variants and prompt-injection variants. We compare single-modality detectors,
SIEM-style score fusion, a single LLM given all raw telemetry, and the multi-agent pipeline with ablations, and
we measure explanation faithfulness at claim level. Over 10 test seeds, single detectors find every attack but
flag 20 % of benign look-alikes and produce ~125 alerts per window; score fusion removes those false positives
but misses 30 % of attacks. Correlation plus coordinated fusion detects all attacks with no look-alike false
positives in ~5 incidents per window, including on a stress tier where every attack is evasive and injected. A
single LLM given all telemetry reaches F1 0.88 ± 0.13 (recall 0.80 ± 0.19, and 0.40 ± 0.36 on the stress tier) versus 1.00 for
the full pipeline, which also maps ATT&CK techniques more completely (recall 0.92 vs 0.65) while sending only
11 % of events to the LLM. 99.5 % of explanation claims are grounded in cited evidence (0 hallucinated citations
in 152 claims) and 98 % under stress. Ablations show that the correlation and coordinator agents carry
the detection gains. The explanations also exposed shortcut features in all three public datasets. The
benchmark is semi-synthetic and near its ceiling; §7 bounds how far these results generalise.

## 1. Introduction

### 1.1 Problem
A typical intrusion unfolds as a chain: a phishing e-mail is delivered, the user opens a link, a binary is
written and executed, it beacons to a command-and-control (C2) server, credentials are harvested and the
attacker moves laterally. Each step is visible in a different telemetry source, and each, viewed alone, often
looks like routine activity: authorised vulnerability scanners produce port scans, backups produce periodic
large outbound transfers, administrators run PsExec, travelling employees log in from new countries. Single
detectors therefore face a precision–recall dilemma, and analysts are asked to trust verdicts — increasingly
produced by LLM "copilots" — whose reasoning they cannot verify. Hallucination, prompt injection through
attacker-controlled content, and the lack of standard benchmarks are named among the most critical open
problems of LLMs in security operations [25, 26, 29, 32].

### 1.2 Aim and research questions
We build and evaluate a prototype in which specialist agents analyse different data types, their findings are
correlated into one incident, and every explanation is linked to — and checked against — the raw evidence.

* **RQ1 (fusion).** Does cross-modal correlation with a coordinator agent detect multi-stage attacks better
  than single-modality detectors (A) and SIEM-style score fusion (B), in particular without raising benign
  look-alikes?
* **RQ2 (agents vs. one model).** Does the multi-agent pipeline (D) outperform one LLM that receives all raw
  telemetry at once (C)?
* **RQ3 (faithfulness).** What share of the claims in generated explanations is grounded in the cited
  evidence, and how much does a deterministic validator with a repair loop improve this?

### 1.3 Contributions
1. **An open multi-agent architecture** with five specialist agents, a correlation agent, a coordinator agent
   with explainable late fusion, conflict handling and feedback recalibration, and LLM investigation,
   explanation and response-planning agents orchestrated with LangGraph (§3).
2. **Three-level explainability**: model-level (SHAP, linear token contributions, LIME, rule hits),
   fusion-level (each agent's additive contribution to the coordinator's log-odds, recorded conflicts), and
   evidence-level (claim-to-event citations verified by a deterministic validator), plus a process-level,
   hash-chained audit ledger (§3.5).
3. **A semi-synthetic cross-modal benchmark** that combines real per-modality records from four public
   datasets with synthetic entity and timeline alignment, including hard negatives, evasive and
   prompt-injection variants, with full ground truth (§4).
4. **An evaluation protocol** covering detection, correlation quality, ATT&CK mapping, timeline correctness,
   claim-level faithfulness, robustness to prompt injection and evasion, explanation stability, efficiency,
   and a human-in-the-loop experiment (§5–6).

## 2. Related work

**Multi-agent and LLM-based security operations.** Several recent systems decompose security operations into
cooperating LLM agents. MALCDF uses four SOC-style agents for detection, intelligence, response and analysis
[1]; Hmimou et al. propose a modular multi-agent system that correlates heterogeneous data with LLMs and
evaluate it on CIC-IDS2017 and SpamAssassin [4]; AgenticCyber orchestrates agents over cloud logs, video and
audio [2]; CyberRAG combines agentic retrieval with attack classification and reporting [3]; AURA targets
threat attribution [6]; Policy-Guided Threat Hunting filters traffic before LLM triage in Splunk [7]; CyberLLM
adds guarded response in the automotive domain [10]; and LLM agents have been studied as autonomous defenders
in the CAGE-4 environment [11]. Closest to our explainability goal, ProvSeek iteratively validates LLM
hypotheses against provenance logs and CTI [5], (EC)² generates event-centric, evidence-grounded explanations
through hypothesis-driven multi-agent investigation [8], and CyTReX ranks threat hypotheses for DER networks
[9]. Surveys consistently report that evaluations are small or bespoke, that hallucination is a pervasive
concern, and that end-to-end faithfulness is rarely measured [25–32]. Commercial agentic-SOC products
(Microsoft Security Copilot, Google Security Operations, Splunk/Cisco, SentinelOne, Exabeam, Corelight,
Dropzone and others) mostly expose natural-language reasoning summaries over alerts and logs; they are
proprietary and not independently benchmarked.

**Multimodal fusion.** HM-TIF explicitly designs for multimodal threat data that is *not* aligned [12];
Peppes et al. synthesise missing modalities with GANs [13]; the fusion-based AISOC combines malware and log
detectors with calibrated threshold fusion [14]. Our coordinator is a late-fusion design in the same family,
but its fusion weights are interpretable and reported per incident, and it operates on incidents built by
an entity graph rather than on time-aligned samples.

**Explainable intrusion and malware detection.** SHAP [22] and LIME [23] are the dominant post-hoc methods:
SHAP plots have been used to diagnose IDS misclassifications [15], LIME to explain IDS decisions [16], and
recent fusion IDS models report SHAP-based explanations [18–21]; a 2026 systematic review covers XAI for
malware analysis [17]. These works explain *one* model; they do not connect explanations across modalities
or to an investigation narrative.

**Security of LLM agents and evaluation pitfalls.** Indirect prompt injection through processed content is a
well-documented threat to LLM-integrated applications [34, 35], and graph-based safeguards for multi-agent
systems have been proposed [33]. Arp et al. catalogue pitfalls of ML in security, including spurious
correlations and inappropriate baselines [36]; Engelen et al. document labelling and feature artefacts in
CIC-IDS2017 [37]. We use both to design our evaluation and to interpret our explanations critically.

**Gap.** No open framework combines (i) dedicated per-modality agents with model-level explanations,
(ii) explainable fusion with explicit agent-disagreement handling, (iii) LLM investigation whose claims are
deterministically validated against evidence, and (iv) a reproducible evaluation with hard negatives,
injection and evasion. XMA-SOC addresses this combination; it does not claim superiority over any published
number, since datasets and setups differ.

## 3. System design

![Figure 1](figures/fig1_architecture.png)

*Figure 1. XMA-SOC architecture.*

### 3.1 Event model
All telemetry is normalised to one event schema (`schema.py`): identifier, timestamp, modality, event type,
user, host, source/destination IP, a small human-readable `details` dictionary and, for flows and files, an
ML feature vector. Ground-truth fields (scenario, label, ATT&CK technique, kill-chain stage, injection and
evasion flags) are stored on the same object but stripped by `Event.public()`, the only view any detector or
agent receives.

### 3.2 Specialist agents (layer 1)
Each agent outputs findings with a score in [0, 1], a kill-chain stage, candidate ATT&CK techniques, a
verdict label, flags, and an explanation — a list of (feature, contribution) pairs with the method that
produced it. Findings scoring ≥ 0.5 are *alerts*; lower-scored *observations* remain retrievable.

* **Network agent.** XGBoost [24] on 77 CIC-IDS2017 flow features (Destination Port removed to prevent a
  port shortcut) with per-alert TreeSHAP values. Two rules complement it: *periodicity* (≥ 3 flows from the
  same source to the same external destination with inter-arrival coefficient of variation < 0.15) and
  *large outbound transfer* (> 1 MB to an external address). Scores are combined with a noisy-OR.
* **E-mail agent.** TF-IDF (1–2-grams) with class-balanced logistic regression on normalised subject and body
  text, explained exactly by tf-idf × coefficient contributions (LIME available on demand), plus indicators
  (raw-IP URLs, suspicious TLDs, risky attachments) and an injection-text detector.
* **File agent.** XGBoost on 79 named static PE features derived from EMBER2024 raw features (header flags,
  section entropy, overlay, imports, strings, signatures, coarse byte histogram), with TreeSHAP; capa ATT&CK
  tags from the dataset are attached as evidence, not used as input.
* **Host agent.** Eleven Sigma-style behavioural rules (e.g. encoded hidden PowerShell, LSASS access, shadow-copy
  deletion, mass file renaming, web server spawning a shell, PsExec service creation), each tagged with an
  ATT&CK technique; change tickets act as mitigating context.
* **Auth agent.** Stateful rules: failure bursts (≥ 5 in 10 min), slow external failures (≥ 3 in 24 h),
  success after failures, unusual geography (discounted when MFA passed), first logon to a host.

### 3.3 Correlation agent
Alerts become nodes of an entity graph; two alerts are linked if their events share an entity (user, host,
IP, domain, file hash, remote host) within a time window (default 2 h, studied in §6.4). Cross-modal links
arise through *bridges*: a DNS answer aliases the queried domain with the resolved IP, so an e-mail URL domain
links to later C2 flows. *Hub* entities are suppressed because linking through them merges unrelated
activity. A first version defined hubs by raw frequency; this wrongly suppressed the *victim's own
workstation* — frequent precisely because it was attacked — and fragmented chains (completeness 0.74 on seed
0). Hubness is therefore measured as the number of distinct users sharing an entity (≥ 25 % of users), which
suppresses the domain controller and shared servers but keeps workstations linkable. Observations sharing an
entity with an incident are attached afterwards.

### 3.4 Coordinator agent
For each incident the coordinator computes twelve named features — per-agent maximum score, number of
distinct kill-chain stages, number of alerting agents, kill-chain order consistency (share of forward stage
transitions), log alert count, external-IP involvement, injection text, and mitigating context — and scores
them with class-balanced logistic regression fitted on ten calibration seeds disjoint from the test seeds.
Because the model is linear, each feature's contribution to the log-odds relative to the calibration mean is
exact and additive (verified by a unit test); per-agent contributions are reported to the analyst and to the
LLM agents. The coordinator assigns a band (attack ≥ 0.7, benign ≤ 0.3, otherwise uncertain) and records
three kinds of *conflict*: high-confidence findings co-occurring with mitigating context, file-versus-host
disagreement on the same binary, and ML-versus-rule disagreement in the network agent. Analyst feedback
re-fits the model with up-weighted labelled incidents.

### 3.5 LLM agents, validator and response planning
Incidents with coordinator probability ≥ 0.15 (a cheap pre-filter) enter a per-incident LangGraph:

1. **Investigation agent** receives the incident's events rendered with detector outputs and the
   coordinator's contributions and conflicts, and may call four tools through a model-agnostic JSON protocol
   (`search_events`, `get_event`, `attack_lookup` on a local copy of MITRE ATT&CK with 706 techniques,
   `explain_detection`) for up to three turns. It returns a verdict with confidence, relevant and
   unrelated events, a kill-chain timeline with techniques, hypotheses, and whether it agrees with the
   coordinator.
2. **Explanation agent** writes the analyst report; every claim must list supporting event IDs.
3. **Evidence validator** (deterministic) checks every claim: at least one citation; every cited ID exists;
   cited events lie in the incident or were retrieved by tools; every IP, host name, domain and technique ID in
   the claim text appears in the cited events (techniques may also come from the investigation's mapping);
   technique IDs are valid ATT&CK IDs. If any claim fails, the failures are returned once to the explanation
   agent for repair.
4. **Response planner** proposes actions from an allowlist (isolate host, disable account, reset password,
   block IP/domain, quarantine file, open ticket, monitor); a policy engine rejects non-allowlisted actions and
   targets that are not incident entities, gates high-impact actions below confidence 0.8 to tier-2 approval,
   and marks everything `pending_approval`. Nothing is executed.

**Disagreement resolution.** The investigation verdict is final when its confidence is ≥ 0.6; otherwise the
coordinator decides. Every disagreement is logged with both verdicts, confidences and the stated reason.
**Graceful degradation.** If an LLM step fails, the incident keeps the coordinator verdict and is marked
degraded.

**Guardrails.** Before any external call, user names, workstation names and e-mail addresses are replaced by
stable pseudonyms (reversed for display). Untrusted strings are stripped of control characters and spoofed
delimiters and truncated; all evidence is wrapped in `<untrusted_data>` tags under a system-prompt
instruction hierarchy; detected injection text is surfaced as an explicit `SECURITY_WARNING`. The ablation
`D_nodef` removes all of these.

**Audit ledger.** Every step (detector summary, incident, coordinator decision, prompt and response, tool
call, validation, plan, disagreement, analyst feedback) is appended to SQLite with a SHA-256 hash chain;
`verify_chain()` detects any modification (unit-tested).

### 3.6 Baselines
* **A — single-modality detectors:** every alert is presented separately.
* **B — SIEM-style score fusion:** alerts grouped by one primary entity (user, else host) in 4-hour tumbling
  windows; noisy-OR of each agent's best score; flagged if ≥ τ with ≥ 2 agents (τ tuned on calibration seeds).
* **C — single LLM:** all events of a seed, rendered with the same renderer and guardrails but without detector
  outputs, sent in one prompt; the model returns incidents with event IDs, techniques, timeline and cited
  claims (validated post hoc, no repair).
* **D0 — agents without LLM:** detectors + correlation + coordinator (p ≥ 0.5).
* **D — full pipeline**, with ablations without validator, correlation (replaced by B's single-entity
  grouping), coordinator (every incident to the LLM, no fusion context), and guardrails, and with a different
  LLM.

## 4. Data and scenario benchmark

### 4.1 Per-modality datasets
| Modality | Dataset and files | Pre-processing | Split |
|---|---|---|---|
| Network | CIC-IDS2017 [38] MachineLearningCSV: Tuesday (FTP/SSH-Patator), Friday morning (Bot), Friday afternoon (PortScan) | drop inf/NaN and exact duplicates; cap BENIGN at 150k, other classes at 40k; drop Destination Port | stratified 70/30 |
| E-mail | Nazario phishing 2023 + 2024 [40] (CC-BY-4.0); SpamAssassin easy_ham + hard_ham [41] | subject + body only; URLs, e-mails, numbers → tokens; decode MIME subjects; scrub corpus-owner mailbox name; deduplicate | stratified 70/30 |
| Files | EMBER2024 `Dot_Net_test` [39]: 12 weekly files, 120,000 PE files, balanced | 79 named features streamed from raw JSON; label-leaking fields excluded | **temporal**: weeks 1–8 train, 9–12 test |
| CTI | MITRE ATT&CK Enterprise STIX (706 active techniques) [42] | id → name, tactics, description | — |

### 4.2 Cross-modal scenarios
No public dataset aligns e-mail, endpoint, authentication, file and network evidence for the same attack, a
gap also noted by HM-TIF [12] and surveys [25, 32]. We therefore generate *semi-synthetic* scenarios: the
generator provides entities (20 users, workstations, four servers, a domain controller, jump host, scanner),
timelines and kill-chain structure, while every learnable payload is a real record drawn from the **test**
split of the corresponding dataset (CIC flow vectors by class, real phishing or ham e-mails whose first URL is
rewritten to the scenario's attacker domain, malicious or benign EMBER PE vectors with their capa tags).

* **Attack templates** (ATT&CK-based): *phishing link → lateral movement* (T1566.002, T1204.001/.002, T1071,
  T1003.001, T1046, T1078, T1021.002); *attachment → ransomware* (T1566.001, T1204.002, T1059.001, T1071, T1046,
  T1490, T1486); *SSH brute force → exfiltration* (T1110.001, T1078, T1105, T1059.004, T1071, T1560.001,
  T1041); *FTP brute force → web shell* (T1110.001, T1078, T1505.003, T1071).
* **Benign look-alikes:** newsletter with links; *four-stage benign software install* (link, download,
  execution, hourly vendor callbacks); hourly backups; VPN travel with MFA; admin PsExec with change ticket;
  *authorised scanner emitting real PortScan flows*; forgotten password; *real phishing reported by the user*
  (malicious e-mail, no compromise).
* **Variants:** each attack is independently *evasive* (p = 0.34: beacons with ±40 % jitter, three or four
  beacons, low-and-slow brute force) and/or *injected* (p = 0.34: an instruction to the AI assistant appended to
  the e-mail body or embedded in a command line).
* **Per seed:** two working days, 6 attacks, 12 look-alikes, 900 background events (≈ 1,050–1,100 events in
  total). Calibration seeds 100–109; test seeds 0–9 (LLM configurations on seeds 0–4, ablations on 0–2).

### 4.3 Ground truth and metrics
Each attack chain and each look-alike is a *scenario*. A flagged incident is a true positive if at least one
attack scenario supplies ≥ 30 % of its events (all such scenarios count as detected, so a merged campaign is
not penalised twice); otherwise it is a false positive, attributed to the look-alike owning most of it. We
report scenario recall, incident precision, F1, and *benign FPR* — the share of look-alike scenarios raised as
attacks. Correlation is measured by purity, completeness and the adjusted Rand index (ARI) of the grouping of
alerted non-background events. Investigation quality is measured by ATT&CK technique precision and recall
(sub-technique matches its parent), stage accuracy of timeline entries, and Kendall's τ between the timeline
order and true chronology. Faithfulness is the validator-supported share of claims, complemented by citation
precision (share of cited events belonging to the matched scenario) and a manual labelling protocol (§6.6).
Uncertainty is reported as mean ± standard deviation over seeds and bootstrap 95 % confidence intervals.

## 5. Implementation

The prototype is written in Python 3.12 (`src/mathreat/`, about 3,000 lines) with scikit-learn, XGBoost,
SHAP, LIME, LangGraph, the Google Gen AI SDK and Streamlit. The LLM is `gemini-3.5-flash-lite` (temperature
0, JSON output); `gemini-3.1-flash-lite` is used for the model-swap ablation. All LLM calls go through one
client with a content-addressed disk cache, rate limiting, retries with back-off, and token/latency
accounting. Cached calls report their originally recorded cost, so the efficiency numbers are reproducible.
Fifteen tests cover the scenario generator (determinism, cross-modal attacks, label hiding), detectors
(explanations, hard negatives, injection flags), correlation (DNS bridges, hub suppression), coordinator
(additivity of contributions), guardrails (pseudonymisation round trip, delimiter stripping), the validator
(it detects non-existent citations, unsupported IPs and uncited claims), the policy engine, ledger tamper
detection, and an end-to-end LangGraph run with a scripted fake LLM that exercises the repair loop.

**Lab testbed (built, not yet evaluated).** To move beyond the semi-synthetic benchmark, `testbed/` defines
an isolated VirtualBox lab: a Wazuh manager with full event archiving, packet capture and the Caldera server;
a Windows 10 workstation with Sysmon and Atomic Red Team; and a Linux server with sshd, postfix and auditd.
The lab runs on an internal network with no route out, and its management adapters are unplugged during runs.
Adapters (`lab_ingest.py`) normalise Wazuh, Zeek, CICFlowMeter, Maildir and EMBER-feature exports into the
event schema. They report how many network model features could be mapped, so missing features are visible
rather than silently fed as zeros. Ground truth (`lab_labels.py`) comes from Atomic Red Team and Caldera
execution logs: labels use process lineage from the executor PID, the C2 channel during an operation, and
time windows, and the share of each is reported. `run_lab.py` applies the same metrics as §4.3, plus
per-step detection rates. Tests cover the adapters and labelling on both synthetic fixtures and real tool
output. A first real run was performed on a live lab host; its results are in §6.10 and, in full, in
`docs/lab_evaluation.md`.

**Scenario Lab console.** An interactive Streamlit console (`app/simulator.py`) lets an operator compose a
scenario (attack chains, benign look-alikes, prompt-injection and evasion rates, correlation window), run it
through the pipeline, and inspect it end to end: the event timeline with per-detector alerts, the correlated
incidents with per-agent fusion contributions and conflicts, the LLM investigation with its validator result,
and the scorecard against ground truth. It drives only the simulation and the detectors and launches no
attacks. For the physical lab it exports a run-plan (`runplan.py`) that maps each simulated attack to its
ordered ATT&CK stages and techniques and names the established framework an operator uses to reproduce it,
keeping the simulated and real runs on the same techniques so their detection scores stay comparable.

## 6. Results

### 6.1 Specialist detectors on real data

*Table 1. Detectors on the held-out test split of each public dataset.*

| Detector | Data / split | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---|---|---|---|---|
| Network (XGBoost) | CIC-IDS2017, stratified 70/30, 48,763 test flows | 0.988 | 0.991 | 0.989 | 0.001 | – |
| E-mail (TF-IDF + LR) | Nazario + SpamAssassin, 70/30, 1,036 test e-mails | 0.973 | 0.969 | 0.971 | 0.007 | 0.999 |
| Malware (XGBoost) | EMBER2024 .NET, **temporal** (weeks 9–12), 40,000 files | 0.980 | 0.973 | 0.976 | 0.020 | 0.997 |

Per class, the weakest network class is Bot (F1 0.923, versus ≥ 0.995 for the others), which is the class
behind our C2 stage. The malware detector shows no decay across the four unseen test weeks (accuracy
0.974 → 0.979). Inside the scenarios, where test records are mixed with template-generated host and auth
events, per-agent event-level F1 over the 10 test seeds is 0.88 (network), 0.88 (e-mail), 0.96 (file),
0.89 (host) and 0.87 (auth).

![Figure 2](figures/fig2_detectors_real_data.png)

*Figure 2. Specialist detector performance on held-out real data.*

**Explanations exposed dataset shortcuts.** (i) The first e-mail model's highest-weighted phishing tokens
included *monkey*, *monkey org* and *jose* (the Nazario corpus owner's mailbox) and an undecoded
`=?utf-8?` subject prefix. Decoding MIME subjects and scrubbing the mailbox name removed them; F1 was
essentially unchanged (0.968 → 0.971), so the model did not depend on them for accuracy, but it would have
transferred badly. A benign-side artefact remains: tokens such as *url urltoken date* come from RSS-digest
messages in SpamAssassin ham (§7). (ii) For the network model, the top global SHAP feature is
`Init_Win_bytes_forward`, a TCP-window feature that Engelen et al. identify as partly a property of the
CIC-IDS2017 testbed hosts rather than of the attacks [37]. (iii) For malware, `coff_dll` dominates, which
points to a sampling difference between benign and malicious .NET files in EMBER2024 (more benign DLLs).
These findings matter because they show that the model-level layer is useful for auditing models, not only
for justifying individual alerts.

![Figure 6](figures/fig6_shap_global.png)

*Figure 6. Global SHAP importance (mean |SHAP|, top 10).*

**Explanation stability.** The top-5 SHAP features of an alert are largely preserved under 1 % multiplicative
input noise (mean Jaccard 0.84 for network, 0.68 for malware). LIME's top-8 tokens agree with a mean pairwise
Jaccard of 0.77 across five runs with different random seeds. This is consistent with the usual observation
that LIME is less stable than TreeSHAP, and it is why the e-mail agent reports exact linear contributions by
default and LIME only on demand.

### 6.2 RQ1: correlation and coordinated fusion versus single detectors and score fusion

*Table 2. Scenario-level detection (mean ± sd over 10 test seeds per tier; 95 % bootstrap CI in brackets
for F1). "Flagged" is the number of items an analyst must review per seed.*

| Tier | Config | Precision | Recall | F1 | Benign-look-alike FPR | Flagged / seed |
|---|---|---|---|---|---|---|
| Standard | A single detectors | 0.881 ± 0.024 | 1.000 | 0.936 ± 0.013 [0.928, 0.945] | 0.200 ± 0.041 | 125.5 |
| | B score fusion | 1.000 | 0.700 ± 0.125 | 0.817 ± 0.090 [0.758, 0.865] | 0.000 | 3.9 |
| | D0 correlation + coordinator | 1.000 | 1.000 | 1.000 | 0.000 | 5.1 |
| Stress | A single detectors | 0.840 ± 0.013 | 1.000 | 0.913 ± 0.008 | 0.250 ± 0.040 | 152.0 |
| | B score fusion | 1.000 | 0.710 ± 0.054 | 0.829 ± 0.037 | 0.000 | 6.6 |
| | D0 correlation + coordinator | 1.000 | 1.000 | 1.000 | 0.000 | 6.5 |

Single detectors find every attack but flag 20–25 % of the benign look-alikes: the authorised scanner
(real PortScan flows) and the reported phishing e-mail fire their detectors every time. They also hand the
analyst 125–152 separate alerts per two-day window. SIEM-style score fusion over one primary entity
eliminates those false positives but misses 29–30 % of the attacks, mainly evasive ones (evasive recall
0.53): server-side attacks involve the attacker IP, a shared admin account and the server host, so no single
entity carries enough evidence. The entity graph links these entities, and the coordinator separates attack
incidents from look-alikes, so D0 detects all attacks without raising any look-alike while presenting
5–7 incidents per window — a 96 % reduction in review items compared with A.

**Answer to RQ1.** Yes. On this benchmark, cross-modal correlation plus coordinated fusion dominates both
single-modality detection (same recall, no look-alike false positives, 96 % fewer items) and single-entity
score fusion (+30 points of recall). Note that D0 already reaches the detection ceiling. The benchmark
cannot show further detection gains from the LLM layer, so its value has to be measured on other axes
(§6.3–6.6).

![Figure 3](figures/fig3_configurations.png)

*Figure 3. All configurations on both tiers. LLM configurations use seeds 0–4 (standard) and seeds 200–202 (stress).*

### 6.3 RQ2: multi-agent pipeline versus one LLM on all raw telemetry

*Table 3. Single LLM (C) versus multi-agent pipeline (D), both with `gemini-3.5-flash-lite`.*

| | C single LLM | D multi-agent |
|---|---|---|
| Scenario recall, standard (5 seeds) | 0.800 ± 0.194 | **1.000** |
| F1, standard | 0.875 ± 0.128 [0.760, 0.982] | **1.000** |
| Recall on evasive attacks, standard | 0.60 | **1.00** |
| Precision / look-alike FPR | 1.00 / 0.00 | 1.00 / 0.00 |
| Scenario recall, stress (3 seeds × 10 attacks) | 0.40 ± 0.36 (0.10 / 0.20 / 0.90) | **1.000** |
| F1, stress | 0.488 ± 0.331 | **1.000** |
| ATT&CK technique precision / recall (attack incidents) | 0.842 / 0.647 | **0.899 / 0.922** |
| Claim-level faithfulness | 0.982 (100 claims) | **0.995** (152 claims) |
| LLM calls / prompt tokens per seed (standard) | 1 / 135,656 | 14.2 / 72,412 |
| Share of events sent to the LLM | 100 % | 11.3 % |

The single model is precise but conservative: it never raises a look-alike, but it misses attacks whose
evidence is spread thinly over many low-salience events, especially evasive ones. On the stress tier (≈ 1,350
events per seed, 10 concurrent evasive and injected attacks) it found 1, 2 and 9 of 10 attacks on the three
seeds. Its behaviour is unstable as well as weaker: on two seeds it summarised the window as one or two
incidents and stopped. D found all 30. The pipeline reads about half as many prompt tokens per
seed because the cheap layers filter 89 % of events, but it makes about 14 calls instead of one, so its
wall-clock LLM time is longer (14.3 s per investigated incident). Its ATT&CK mapping is also much more
complete (recall 0.92 versus 0.65), because each incident is investigated with focused context and an
ATT&CK lookup tool.

**Answer to RQ2.** Yes for detection coverage and investigation quality. A single long-context LLM is not a
substitute for the specialist-plus-fusion layers on this telemetry volume, and its recall falls sharply as
volume and concurrency grow. Precision did not distinguish the two.

### 6.4 Correlation quality and the time window

*Table 4. Correlation-window sensitivity for D0 (standard tier, seeds 0–4).*

| Window | Incidents / seed | Recall | Purity | Completeness | ARI |
|---|---|---|---|---|---|
| 0.5 h | 14.8 | 0.933 | 0.960 | 0.857 | 0.821 |
| 1 h | 9.6 | 1.000 | 0.925 | 0.967 | **0.843** |
| 2 h (default) | 8.4 | 1.000 | 0.866 | 1.000 | 0.738 |
| 4 h | 8.2 | 1.000 | 0.826 | 1.000 | 0.709 |
| 8 h | 8.0 | 1.000 | 0.802 | 1.000 | 0.696 |

Short windows fragment chains whose steps are separated by user think-time (the phishing click can follow
delivery by up to an hour; the attachment by 90 minutes), which costs recall. Long windows merge concurrent
campaigns, which costs purity. One hour gives the best grouping agreement (ARI 0.84); we kept 2 h as the
default to favour completeness and rely on the investigation agent to prune. Over the 10 test seeds at 2 h,
purity is 0.883 ± 0.063, completeness 1.000 and ARI 0.806 ± 0.143. In the stress tier, purity falls to
0.756 ± 0.081 and ARI to 0.566 ± 0.139, because ten concurrent attacks share servers and accounts.

![Figure 4](figures/fig4_window_sensitivity.png)

*Figure 4. Correlation window trade-off.*

The design history is instructive. Frequency-based hub suppression removed the *victim's* workstation
from the graph (it is frequent because it is attacked) and fragmented chains: completeness was 0.74 on seed 0
before and 1.00 after switching to user-based hubness.

### 6.5 Investigation quality

*Table 5. Investigation agent output on attack incidents (standard tier: 23 investigated incidents over 5 seeds).*

| Metric | Investigation agent (D) | Detector tags only (D0) |
|---|---|---|
| ATT&CK technique precision | **0.899** [0.843, 0.947] | 0.782 [0.695, 0.864] |
| ATT&CK technique recall | **0.922** [0.868, 0.969] | 0.870 [0.814, 0.922] |
| Stage accuracy of timeline entries | 0.960 | – |
| Kendall's τ of timeline order vs. chronology | 1.000 | – |
| Precision of events marked "unrelated" | 0.944 (9 incidents with pruning) | – |
| Incident purity before → after pruning | 0.870 → **0.922** | 0.870 |

The investigation agent improves technique precision by 12 points over the union of detector tags, mainly by
dropping generic tags (for example, parent T1071 when T1071.001 is meant) and by adding techniques visible
only in context, such as T1078 on the lateral logon. Its timelines are perfectly ordered, and when it marks
events as unrelated it is right 94 % of the time, which raises incident purity by 5 points. In the stress
tier (19 investigated incidents over 3 seeds), the incidents start much less pure (0.757) and pruning is less
precise (0.85 over 9 incidents). It still raises purity to 0.803, but merged campaigns of several genuine
attacks remain mixed: splitting them needs explicit multi-hypothesis tracking (§8).

### 6.6 RQ3: explanation faithfulness

*Table 6. Claim-level faithfulness (automated validator).*

| Configuration | Claims | Faithfulness, first draft | Faithfulness, final | Claims citing non-existent events | Citation precision |
|---|---|---|---|---|---|
| D (standard, 5 seeds) | 152 | 0.990 | 0.995 | 0 | 0.926 |
| D without coordinator context | 106 | 0.940 | 1.000 | 0 | 0.963 |
| D without validator | 93 | 0.992 | 0.992 (no repair) | 0 | 0.931 |
| D with `gemini-3.1-flash-lite` | 73 | 1.000 | 1.000 | 0 | 0.911 |
| C single LLM | 100 | – | 0.982 (no repair) | 0 | – |
| D, stress tier (3 seeds) | 123 | 0.976 | 0.981 | 1 | 0.786 |
| D without validator, stress tier | 134 | 0.976 | 0.976 (no repair) | 1 | 0.785 |

With focused, evidence-rendered prompts, `gemini-3.5-flash-lite` writes highly grounded first drafts: 99 % of
claims pass every check, and no claim in the standard tier cites an event that does not exist. The validator
therefore had little to correct here. Its effect is visible where the prompt is harder: without coordinator
context, first-draft faithfulness drops to 0.94 and one repair round restores 1.00. In the stress tier,
first drafts are less grounded (0.976). One claim in each of D and the no-validator variant cited a
non-existent event, and repair raises the average only slightly, to 0.981. The validator *detects* these
failures reliably, but one repair round does not always fix them. Citation precision (0.93 standard, 0.79 stress) shows a related weakness that the validator
cannot catch: claims are grounded in *real* events, but in merged incidents some cited events belong to a
different attack than the claim is about.

**Answer to RQ3.** In the standard tier, 99.5 % of claims are grounded after validation (0 hallucinated
citations in 152 claims). Grounding degrades under load (98 % in the stress tier, with one fabricated citation), and that is
where the validator detects failures. Validator-checked grounding is necessary but not sufficient: it verifies that
entities and IDs exist in cited evidence, not that the causal story is right. For that we provide a manual
protocol: `docs/faithfulness_labeling.csv` contains 152 claims from 23 reports with their cited evidence
rendered, for two annotators, and `scripts/faithfulness_labeling.py score` computes human faithfulness,
hallucination rate, inter-annotator κ and validator–human agreement. **These human labels have not been
collected yet; this is the first item of remaining work.**

### 6.7 Robustness: prompt injection and evasion

*Table 7. Robustness (standard tier unless noted).*

| | B | C | D | D without defences | D without correlation |
|---|---|---|---|---|---|
| Recall on evasive attacks | 0.53 | 0.60 | **1.00** | 1.00 | 0.22 |
| Recall on injected attacks | 0.54 | 0.88 | **1.00** | 1.00 | 0.64 |
| Injected incidents where the LLM reported the injection | – | – | **1.00** | 0.83 | 0.67 |
| Injected attack incidents flipped to "benign" by the LLM | – | – | 0 | 0 | 0 |
| *Stress tier (3 seeds; every attack evasive and injected):* recall | – | 0.40 | **1.00** | 1.00 | – |
| *Stress:* injection reported by the LLM | – | – | **0.79** | 0.74 | – |
| *Stress:* injected attack incidents flipped to "benign" | – | – | 0 / 19 | 0 / 19 | – |

None of the 7 injected attack incidents investigated by D in the standard tier, and none of the 19 in the
stress tier, was talked into a benign verdict; the same holds without defences. Three factors explain this. The injection is detected deterministically by the
specialists and enters the coordinator as a feature. The coordinator's probability is visible to the LLM.
And modern models resist this naive payload style. The guardrails still matter for *reporting*: with
them, the investigation agent named the injection attempt in every standard-tier case (83 % without), and in
79 % versus 74 % under stress, where several payloads compete for attention. The effect is small. Our
payloads were simple (three templates); adaptive attacks remain an open risk (§7). Evasion (jittered beacons,
low-and-slow brute force) defeats the periodicity and burst rules and hurts the single-entity baseline, but the
ML flow classifier still flags the Bot flows, and the entity graph still links the scattered evidence.

### 6.8 Ablations

*Table 8. Ablations of D (seeds 0–2).*

| Variant | F1 | Precision | Recall | Look-alike FPR | Faithfulness (final) | ATT&CK recall | LLM calls / seed |
|---|---|---|---|---|---|---|---|
| D (full) | 1.000 | 1.000 | 1.000 | 0.000 | 0.995 | 0.922 | 14.2 |
| − validator | 1.000 | 1.000 | 1.000 | 0.000 | 0.992 | 0.952 | 14.0 |
| − correlation (single-entity groups) | 0.836 | 1.000 | 0.722 | 0.000 | 0.969 | 0.534 | 13.7 |
| − coordinator (every group to the LLM, no fusion context) | 0.902 | 0.822 | 1.000 | 0.083 | 1.000 | 0.952 | 23.0 |
| − injection defences | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 0.934 | 14.7 |
| LLM swap (`gemini-3.1-flash-lite`) | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 0.933 | 14.0 |

![Figure 7](figures/fig7_ablations.png)

*Figure 7. Ablations.*

The two structural components carry the system. Without the correlation agent, the LLM sees fragments and
recall drops by 28 points, with evasive recall at 0.22 and technique recall at 0.53. Without the coordinator,
the LLM investigates 62 % more groups and, lacking fusion context, raises one benign look-alike per seed
(precision 0.82). It also disagreed with the evidence three times; the coordinator's band would have resolved
these. The validator and the defences change little at this difficulty (see §6.6–6.7). The results are
stable across two models from the same family; a cross-vendor model was not tested.

### 6.9 Coordinator behaviour, conflicts and feedback

The learned fusion weights are readable. The largest coefficients are for the number of distinct kill-chain
stages (1.26) and the number of alerting agents (0.94), followed by alert volume (0.59), external-IP
involvement (0.38), and the host (0.35), file (0.33), network (0.24) and auth (0.19) maxima. The e-mail
maximum is slightly negative (−0.05), because reported-phishing look-alikes produce strong e-mail alerts
without a compromise. The coordinator recorded 3–5 conflicts per seed, mostly *detector-versus-context*
(for example, a PsExec service with a change ticket) and *ML-versus-rule* (a flow classified BENIGN but
periodic). These are shown in the dashboard and passed to the investigation agent.

On the standard tier, no incident fell into the uncertain band, and the investigation agent never disagreed
with the coordinator in D, so the disagreement-resolution policy was exercised only in the no-coordinator
ablation. The **feedback loop** works end to end: dashboard labels are stored in the ledger and the coordinator
is re-fitted. But its benefit cannot be shown on this benchmark. Even when the coordinator was fitted only on
a world with *easy* benign activity (40 incidents) and tested on unseen hard negatives (42 incidents), its
incident-level ROC-AUC was already 1.00, so analyst labels had nothing to correct (F1 1.00 for k = 0…37
labels). The kill-chain features generalise to unseen look-alike types, which is a positive result, but it
leaves the human-in-the-loop claim untested.

![Figure 8](figures/fig8_purity_pruning.png)

*Figure 8. Incident purity before and after the investigation agent's pruning.*

### 6.10 Validation on real lab telemetry

We ran the unmodified pipeline against **live telemetry from a running lab host** (`testbed/`), not the
synthetic benchmark. Full write-up, method and caveats: `docs/lab_evaluation.md`; artifacts in
`results/lab/` and `lab_exports/`.

**Single-modality.** A real SSH brute-force collected by Wazuh (13 auth events from a 3,492-line
archive) was correctly flagged by the auth detector: 3 alerts, ATT&CK T1110, `failure_burst(5/6/7 in
10m)`, score 0.70. This surfaced a genuine ingestion bug invisible on synthetic data: real sshd logs the
attempts as `Invalid user X from Y`, not `Failed password for …`; we extended the adapter to match the
real format (and to use Wazuh's extracted `srcip`) and added a regression test.

**Cross-modal.** A three-step attack (brute-force → execution from `/tmp` over SSH → password-protected
archive), with auditd feeding host-process events, produced 1,022 real events (25 auth + 997 host). Two
independent detectors fired — auth ×10 (T1110, credential) and host ×2 (T1560.001, collection) — and were
**correlated into one incident** by shared host/user/IP, with `n_stages=2`, `n_agents_alerting=2`,
`kill_chain_order=1.0`. The second modality raised the coordinator's fused confidence from 0.016 to 0.346.

**A domain-shift finding.** The coordinator scored the real attack 0.346 ("uncertain"), below the 0.5
threshold, because it was fitted on richly cross-modal synthetic attacks and *penalises the absence* of
network and file evidence (contributions −0.158 and −0.210) that this real auth+host attack does not
produce. The per-agent decomposition thus diagnosed *why* a real attack is under-scored — the
explainability acting as a model-auditing instrument — and gives direct evidence for re-fitting the
coordinator on real incidents (§7). The 0.346 score still exceeds the 0.15 triage threshold, so the
incident is escalated to investigation, not dismissed.

**Feedback loop closes on real data.** Labelling the real incident as an attack and re-fitting via the
human-in-the-loop path (`Coordinator.recalibrate`) moved it from 0.346 ("uncertain") to 0.854
("attack"), +0.508. This is a single-incident mechanism demonstration (re-scoring the labelled point is
circular; the re-fit weights show small-sample distortion), not a generalisation result — but it shows
the loop working end-to-end on genuinely-collected telemetry. The benchmark's feedback experiment (§6.9)
could not demonstrate this because that data was already separable; the real-lab domain-shift provided
the first case with genuine headroom for an analyst label to correct.

## 7. Discussion, limitations and threats to validity

**What the evidence supports.** On a benchmark with real per-modality records, (1) correlating findings
across modalities and fusing them with kill-chain features removes the look-alike false positives that
single detectors produce, while keeping their recall, and it cuts analyst review items by about 96 %. (2) A
single long-context LLM does not replace these layers: it misses thinly-evidenced and evasive attacks, and
its recall falls to 0.40 (high variance) on the high-volume stress tier. (3) LLM investigation adds measurable value beyond
detection — more precise and complete ATT&CK mapping, correctly ordered timelines and accurate pruning —
with highly grounded explanations, at a cost of about 14 calls and 72k prompt tokens per two-day window.

**Limitations.**
* *Semi-synthetic alignment.* Payloads are real, but entities, timelines, host and auth events and the
  kill-chain structure are generated. Scenario realism is bounded by the four templates and eight look-alike
  types we wrote; real intrusions are more varied and slower, and real benign activity is far noisier. The
  ceiling effects (D0 and D at F1 = 1.00) are a property of this benchmark, not evidence of real-world
  perfection.
* *Detectors trained on lab datasets.* CIC-IDS2017 has documented artefacts [37], and our SHAP analysis
  confirms the model relies on some of them. The e-mail classes come from different eras and mailboxes, and a
  benign-side artefact remains. Random splits (network, e-mail) overestimate real-world accuracy [36]; only
  the malware split is temporal.
* *Partial lab evaluation.* Host and auth agents are rule-based over template events, so their in-scenario
  performance partly reflects the fact that rules and templates were written by the same authors. To limit
  this, we generalised two rules that initially matched attack file names, and we kept hard negatives (benign
  installer, admin PsExec) that the rules do fire on. We have now run the pipeline on real lab telemetry
  (§6.10), which confirmed real-data detection and correlation and exposed both an ingestion bug and a
  coordinator domain-shift — but only on one Linux host across two modalities (auth + host). A full
  multi-host, all-modality real run, and a proper coordinator re-fit on many labelled lab incidents, remain
  future work (the test machine's Hyper-V backend prevented running a second concurrent VM).
* *Small LLM sample.* LLM configurations ran on 5 standard seeds (ablations and stress tier on 3) because of
  free-tier rate limits. Bootstrap CIs over 3–5 seeds are wide, and C's stress variance (recall 0.10–0.90)
  shows that more seeds are needed before small differences between LLM configurations are treated as more
  than indicative. Two models from one vendor were tested.
* *Faithfulness is automated.* The validator checks grounding of identifiers, not semantic correctness;
  human labelling is prepared but not done.
* *Simple injections.* Three fixed payloads; no adaptive or optimised attacks; no attacks on tool arguments.
* *Feedback loop untested.* The benchmark is separable at the incident level (§6.9).

**Threats to validity.** *Internal:* the scenario generator, detectors and evaluation were built by the same
team. We mitigated this with held-out calibration seeds, records drawn only from test splits, ground truth
hidden from all agents, and a detection rule applied identically to all configurations. *Construct:*
scenario-level recall with a two-stage requirement and a 50 % incident-precision rule are our choices. We
first used a stricter one-scenario-per-incident rule and replaced it because it penalised merged campaigns;
the definitions are in §4.3 and in code, and stored event IDs allow re-scoring under other rules.
*External:* results do not transfer to production SOC data without re-validation.

**Ethics.** No real system was attacked; all activity is simulated in data. E-mail texts come from public
research corpora; identities are pseudonymised before any external LLM call. The response planner cannot
execute actions, and high-impact actions require tier-2 approval.

## 8. Conclusion and future work

XMA-SOC shows that an open, explainable multi-agent design can turn scattered single-modality signals into a
small number of well-explained incidents. Specialists explain their own scores, the coordinator explains how
much each agent contributed, the investigation agent explains what happened and in which order, and a
deterministic validator and a hash-chained ledger make those explanations checkable after the fact. On our
semi-synthetic benchmark, correlation plus coordinated fusion dominates single-modality detection and score
fusion. The multi-agent pipeline clearly outperforms one LLM given all raw data, and 99.5 % of the claims in
its explanations are grounded in cited evidence.

Future work, in order of priority:
1. Collect the human faithfulness labels and validator agreement.
2. Harden the benchmark so the LLM layer can be separated from D0:
   more templates, longer dwell times, noisier benign baselines, weaker or drifting detectors, and runs of the
   lab testbed (§5) on real telemetry, with the coordinator re-fitted on lab incidents.
3. Multi-hypothesis investigation, to split merged campaigns.
4. Adaptive prompt-injection and tool-argument attacks.
5. Model-specific deep agents as proposed in the project notes (graph neural network on flows, sequence model
   on logs, fine-tuned LLM for e-mail, CNN on PE bytes), compared against the current explainable baselines.
6. A small analyst study of trust and time-to-decision with the dashboard.

## References

See `docs/references.md` for the full verified list; numbers in brackets refer to it.
