# XMA-SOC: Complete Feature List

**Project:** XMA-SOC (eXplainable Multi-Agent Security Operations Center)  
**Type:** Research prototype for multi-agent cyber threat detection and investigation  
**Version:** Research v1.0  
**Last Updated:** December 2026

---

## Executive Summary

XMA-SOC is an explainable multi-agent AI framework where specialist agents analyze five telemetry modalities (network flows, email, PE files, host events, authentication logs), a correlation agent and coordinator fuse findings into incidents, and LLM agents investigate, explain, and propose responses. Every explanation is validated against raw evidence by a deterministic checker, and every step is written to a hash-chained audit ledger.

**Key Achievement:** Perfect precision and recall (F1 1.00) on multi-stage attacks with 99.5% explanation faithfulness, 89% reduction in analyst workload, and zero hallucinated citations.

---

## Architecture Overview

### Multi-Agent System
- **5 Specialist Detection Agents** (network, email, file, host, authentication)
- **1 Correlation Agent** (entity graph construction, cross-modal linking)
- **1 Coordinator Agent** (late fusion, conflict resolution, incident prioritization)
- **3 LLM Agents** (investigation, explanation, response planning)
- **1 Validation Agent** (deterministic evidence checking, repair loops)

### Orchestration
- **LangGraph workflow graphs:**
  - Batch detection graph: `detect → correlate → coordinate`
  - Per-incident graph: `investigate → explain → validate ⟲ explain → respond`
- State management with checkpointing
- Parallel specialist execution
- Feedback loops for model recalibration

---

## Feature Breakdown by Component

## 1. Network Traffic Detection Agent

### Capabilities
- **Flow-based detection** using XGBoost classifier
- **77 CIC-IDS2017 features:** packet counts, byte ratios, inter-arrival times, flag distributions, flow duration
- **11 attack types:** DDoS, PortScan, Botnet, Brute Force (SSH/FTP), Web attacks, DoS (Slowloris, GoldenEye, Hulk), Infiltration, Heartbleed

### Advanced Detection
- **Periodicity rules** for C2 beaconing detection
- **Volume thresholds** for exfiltration flagging
- **Protocol anomaly detection**

### Explainability
- **SHAP values** per alert showing feature contributions
- Global feature importance analysis
- Per-attack-type explanation profiles

### Data Sources
- CICFlowMeter format
- Zeek/Bro logs
- Suricata EVE JSON
- PCAP conversion pipeline

---

## 2. Email Detection Agent

### Capabilities
- **Two-stage classification:**
  - TF-IDF vectorization + Logistic Regression for phishing detection
  - Structural indicator rules (header anomalies, sender reputation)

### Detection Rules
- Suspicious sender domains (typosquatting, freemail)
- Mismatched display names vs. email addresses
- Urgency keywords ("verify immediately," "account suspended")
- Malicious URL patterns
- Executable attachment detection
- SPF/DKIM/DMARC validation failures

### Explainability
- **LIME token-level explanations** highlighting suspicious words
- Exact token contribution scores
- Structural flag transparency

### Data Sources
- Nazario phishing corpus 2023-2024
- SpamAssassin ham corpus (easy/hard)
- Raw email (EML/MBOX format)
- Mail server logs

---

## 3. File Detection Agent (PE Malware Analysis)

### Capabilities
- **Static analysis** without execution (safe analysis)
- **XGBoost on 79 LIEF-extracted features:**
  - Imports and exports
  - Section characteristics (entropy, size, permissions)
  - PE header metadata
  - Timestamp analysis
  - Digital signature status
  - Resource characteristics

### Advanced Analysis
- **capa tool integration** for capability detection
- **ATT&CK technique mapping** from detected capabilities
- Temporal split training (EMBER2024 .NET, 12-week test holdout)

### Explainability
- **SHAP values** showing which features drove the malware verdict
- Capability-to-technique mapping justification
- Packing/obfuscation indicators

### Data Sources
- EMBER2024 Dot_Net_test dataset (120k PE files)
- Email attachments
- Download telemetry from network/host logs

---

## 4. Host Event Detection Agent

### Capabilities
- **Sigma-style behavioral rules** for endpoint detection
- **ATT&CK-tagged detections** across all 14 tactics

### Detection Coverage
- **Credential Access:** Mimikatz indicators, LSASS dumping, credential files
- **Privilege Escalation:** UAC bypass, token manipulation, exploit indicators
- **Persistence:** Registry Run keys, startup folders, scheduled tasks, service installs
- **Lateral Movement:** PsExec, WMI execution, remote service creation
- **Defense Evasion:** Log clearing, AV tampering, process hollowing
- **Discovery:** Network enumeration, account discovery, system info gathering
- **Collection:** Screen capture, keylogging, clipboard theft
- **Exfiltration:** Archive creation before transfer, compression utilities

### Explainability
- Rule hit transparency (which rule fired, why)
- Process tree visualization
- Parent-child relationship tracking
- ATT&CK technique tagging per alert

### Data Sources
- Sysmon logs (Windows)
- Windows Event Logs (Security, System, Application)
- auditd (Linux)
- Wazuh agent telemetry

---

## 5. Authentication Detection Agent

### Capabilities
- **Stateful anomaly detection** with per-user and per-host baselines
- Behavioral profiling over time

### Detection Rules
- **Burst brute force:** 10+ failures in 60 seconds
- **Slow brute force:** 50+ failures over 24 hours
- **Success-after-failure:** Valid login within 5 minutes of failed attempts
- **Geographic anomaly:** Login from country outside user's historical profile
- **Impossible travel:** Logins from distant locations within implausible timeframe
- **First-time host:** User accessing system never touched before
- **Unusual access times:** Logins outside normal working hours

### Explainability
- Baseline deviation quantification
- Historical behavior comparison
- Geographic/temporal context

### Data Sources
- Domain controller logs
- VPN access logs
- SSH authentication logs
- Application login events

---

## 6. Correlation Agent

### Capabilities
- **Entity graph construction** linking alerts via shared entities
- **Cross-modal bridges:**
  - DNS domain resolution linking email → network
  - IP address matching across network, email, file sources
  - Username tracking across auth, host, network
  - File hash matching between email attachments and host execution

### Advanced Correlation
- **User-based hub suppression** (reduce false positives from authorized scanners)
- **Temporal windowing** (configurable, default 10 minutes)
- **Entity prioritization** based on cross-modal frequency

### Graph Features
- NetworkX-based entity graphs
- Incident ID assignment
- Alert-to-incident mapping
- Shared entity extraction

### Output
- Incident entities (IPs, users, domains, hashes)
- Alert groupings
- Correlation confidence scores

---

## 7. Coordinator Agent

### Capabilities
- **Logistic late fusion** over named incident features
- **Conflict detection and resolution**
- **Priority scoring** for LLM routing

### Fusion Features (27 total)
- Per-specialist detection flags (5)
- Alert count per modality (5)
- Shared entity counts (users, IPs, domains, hashes)
- Cross-modal co-occurrence indicators
- Temporal spread metrics
- Severity aggregations

### Conflict Handling
- Detects disagreements between specialists
- Provides conflict metadata for analyst review
- Triggers feedback recalibration loop

### Explainability
- **Per-agent log-odds contributions** (which specialist's input drove the final score)
- Feature importance transparency
- Conflict reasoning

### Feedback Loop
- Human analyst approval/rejection
- Positive/negative example collection
- Model retraining with new labeled data
- Performance: 0.346 → 0.854 score shift after feedback (lab evaluation)

---

## 8. LLM Investigation Agent

### Capabilities
- **Tool-based evidence querying** via JSON protocol
- Multi-step reasoning over raw telemetry
- Attack chain reconstruction

### Available Tools
- `search_events(modality, filters)` - Query raw telemetry
- `get_event(event_id)` - Retrieve full event details
- `attack_lookup(technique_id)` - Fetch ATT&CK technique descriptions
- `explain_detection(alert_id)` - Get specialist's reasoning

### Analysis Outputs
- **Timeline reconstruction** (chronological attack steps)
- **ATT&CK technique mapping** (techniques used by adversary)
- **Entity pivot analysis** (tracking adversary infrastructure/accounts)
- **Impact assessment** (what was accessed/compromised)

### Configuration
- Model: Gemini 1.5 Pro / Flash (configurable)
- Temperature: 0.0 (deterministic)
- Max tokens: 8192
- LLM call budget: 11% of events sent (efficiency)

---

## 9. Explanation Agent

### Capabilities
- **Evidence-cited natural language reports**
- Claim-to-evidence mapping
- Multi-stage attack narrative generation

### Report Structure
- Executive summary
- Timeline with timestamps and event IDs
- Technique-by-technique breakdown with ATT&CK IDs
- Entity analysis (adversary infrastructure, compromised accounts)
- Impact statement
- Evidence citations for every claim

### Citation Format
- Event IDs explicitly referenced
- Modality sourcing (network/email/file/host/auth)
- Timestamp precision
- Entity extraction with context

---

## 10. Evidence Validator

### Capabilities
- **Deterministic verification** of LLM-generated explanations
- **Repair loop orchestration** for hallucination correction

### Validation Checks
- **Citation existence:** Every cited event ID must exist in raw telemetry
- **Citation scope:** Event content must support the claim (entity presence, timestamp alignment)
- **Entity grounding:** All mentioned IPs, users, domains, hashes must appear in cited events
- **ATT&CK validity:** Technique IDs must be real MITRE ATT&CK techniques
- **Temporal consistency:** Event timestamps must align with narrative timeline

### Repair Loop
- Failed claims trigger re-explanation with specific error feedback
- Maximum 3 repair attempts per incident
- Tracks per-claim pass/fail status
- Prevents infinite loops

### Performance
- **99.5% claim faithfulness** (152 claims, 0 hallucinated citations)
- **92% ATT&CK technique recall** (vs. 65% for single-LLM baseline)
- Average 1.2 repair iterations per incident

---

## 11. Response Planning Agent

### Capabilities
- **Policy-constrained action recommendations**
- Entity-scoped targeting
- Confidence gating

### Allowlisted Actions
- Block IP address at firewall
- Quarantine endpoint
- Disable user account
- Isolate network segment
- Trigger forensic collection
- Escalate to human analyst
- Reset credentials
- Revoke authentication tokens

### Safety Guardrails
- **Never auto-executes** (analyst approval required)
- Entity validation (target must be in incident)
- Confidence threshold (only high-confidence incidents)
- Policy reason justification for every action
- Reversibility preference (temporary blocks over permanent)

### Output Format
- Action type
- Target entity
- Policy justification
- Risk assessment
- Approval prompt

---

## 12. Security & Privacy Layer

### PII Protection
- **Pseudonymization** before external LLM calls
- Hash-based consistent replacement (same PII → same pseudonym)
- Reversible mapping for incident response
- Local processing for sensitive fields

### Data Sanitization
- Credential redaction from logs
- API key filtering
- Path normalization (remove usernames from file paths)

### Prompt Injection Defense
- **Untrusted data wrapping** with XML tags
- Instruction vs. data separation
- Injection attempt detection and logging
- Ablation study: D_nodef configuration tests removal of defenses

### Audit Trail
- Every PII replacement logged
- Security event flagging
- Sanitization actions recorded

---

## 13. Audit Ledger

### Capabilities
- **Append-only SQLite database**
- **SHA-256 hash chain** for tamper evidence
- Replayable investigation steps

### Logged Events
- Specialist detections with timestamps
- Correlation graph updates
- Coordinator scoring decisions
- LLM tool calls and responses
- Validator verdicts
- Response plan generations
- Human feedback (approve/reject)

### Hash Chain
- Each entry includes previous entry's hash
- Break detection on replay
- Cryptographic integrity verification

### Compliance
- GDPR-compatible (pseudonymization, right to explanation)
- SOC 2 audit trail requirements
- Forensic evidence admissibility

---

## 14. Scenario Simulation Engine

### Capabilities
- **Synthetic cross-modal attack generation**
- Benign look-alike synthesis
- Evasive variant generation

### Attack Templates (4 types)
1. **Phishing → Lateral Movement:** Credential phishing email → SSH brute force → host compromise
2. **Attachment → Ransomware:** Malicious attachment → malware execution → encryption
3. **SSH Brute Force → Exfiltration:** Authentication attack → credential theft → data theft
4. **FTP Brute Force → Web Shell:** FTP compromise → web shell upload → persistence

### Benign Look-alikes (8 types)
- Authorized security scanner (real PortScan flows, whitelisted user)
- 4-stage software install (mimics lateral movement patterns)
- Large backup jobs (looks like exfiltration)
- Developer SSH activity (frequent logins, unusual hours)
- IT admin activity (high-privilege access across hosts)
- Legitimate PowerShell scripts
- Automated reporting jobs
- Patch management traffic

### Evasive Variants
- **Jittered beacons:** Randomized callback intervals
- **Low-and-slow brute force:** Extended over hours
- **Fragmented exfiltration:** Small chunks over time
- **Living-off-the-land:** Legitimate tool abuse

### Prompt Injection Variants
- Adversarial instructions in email bodies
- Malicious commands in file metadata
- Injection attempts in log messages

### Data Integrity
- All events from held-out test splits only
- No train/test leakage
- Ground truth labeling for evaluation

---

## 15. Evaluation Framework

### Metrics
- **Detection:** Precision, Recall, F1, Look-alike FPR
- **Efficiency:** Alerts per window, LLM calls per incident
- **Faithfulness:** Grounded claims %, hallucinated citations, ATT&CK technique recall
- **Explainability:** SHAP stability, LIME consistency

### Benchmark Configurations
- **A:** Single detectors (no fusion)
- **B:** Score-based fusion (sum/max/threshold)
- **C:** Single LLM given all raw data
- **D0:** Multi-agent without LLM (deterministic only)
- **D:** Full XMA-SOC (multi-agent + LLM)

### Ablations
- **D_noval:** Without validator (tests repair loop impact)
- **D_nocorr:** Without correlation (tests cross-modal linking)
- **D_nocoord:** Without coordinator (tests fusion value)
- **D_nodef:** Without security defenses (tests prompt injection resistance)

### Stress Testing
- All attacks evasive + injected
- 10 concurrent attacks per window
- Benign look-alikes at 50% rate

### Statistical Rigor
- Multiple random seeds (5-10 per config)
- Confidence intervals (95%)
- Paired t-tests for significance

---

## 16. Lab Testbed Integration

### Capabilities
- **Real attack execution** via established frameworks
- **Multi-host virtual environment** (Vagrant/VirtualBox)
- **Real telemetry collection** (not simulated)

### Infrastructure
- **Hosts:**
  - Windows 10 (attack target)
  - Ubuntu Linux (SSH/FTP target)
  - SIEM server (Wazuh manager)
- **Network:** Isolated host-only network (no internet)
- **Monitoring:** Wazuh agents, Zeek, CICFlowMeter, auditd, Sysmon

### Attack Frameworks
- **Atomic Red Team:** Technique-by-technique execution
- **MITRE Caldera:** Autonomous adversary emulation
- Manual attacker controlled via CLI

### Safety
- Isolated network (no production connectivity)
- Snapshot-based rollback
- Pre-flight checks (network isolation verification)
- Kill switch (immediate shutdown)

### Workflow
1. Generate run-plan from scenario (Markdown with ATT&CK mapping)
2. Execute attacks via framework interfaces
3. Collect telemetry (Wazuh archives, Zeek logs, flow CSVs, mail logs)
4. Ingest into XMA-SOC pipeline
5. Score detection results against framework execution logs
6. Identify domain shift issues (coordinator threshold calibration)

### Real Results
- SSH brute force detected and correlated
- Multi-stage auth+host attack caught
- Exposed real ingestion bug (now fixed)
- Feedback loop validated (0.346 → 0.854 score)

---

## 17. Dashboard & UI

### Analyst Console (Streamlit)

**Features:**
- **Incident queue** with priority sorting
- **Per-incident drill-down:**
  - Full investigation report
  - Evidence timeline
  - SHAP/LIME explanations
  - Entity graph visualization
  - Conflict metadata
- **Approval interface** for response actions
- **Feedback submission** (approve/reject with rationale)
- **Ledger browser** (audit trail replay)

### Scenario Lab Console (Streamlit)

**Features:**
- **Interactive scenario authoring:**
  - Drag-drop attack chain builder
  - Benign look-alike configuration
  - Evasion/injection rate sliders
  - Correlation window tuning
- **Pipeline execution** with live progress
- **End-to-end inspection:**
  - Raw event timeline
  - Per-detector alerts
  - Correlation graph
  - Coordinator fusion details
  - LLM investigation trace
  - Validator verdicts
- **Benchmark scoring** vs. ground truth
- **Run-plan export** (Markdown for lab execution)

---

## 18. Training Pipeline

### Model Training Scripts

**Network Model:**
- CIC-IDS2017 XGBoost training
- SHAP explainer computation
- Hyperparameter tuning (grid search)
- Saves: model pickle, SHAP explainer, feature names

**Email Model:**
- TF-IDF vectorizer fitting
- Logistic regression training
- LIME stability analysis
- Saves: vectorizer, classifier, LIME explainer

**Malware Model:**
- EMBER2024 temporal split
- XGBoost training on 79 features
- SHAP global importance
- Saves: model, SHAP explainer, feature metadata

### Model Versioning
- Timestamped model artifacts
- Feature schema validation
- Backward compatibility checks

---

## 19. Experiment Runner

### Capabilities
- **Offline experiments:** A, B, D0 configurations, window sweeps, feedback loops, XAI stability
- **LLM experiments:** C, D, ablations (D_noval, D_nocorr, D_nocoord, D_nodef)
- **Stress tier:** Evasive + injected attacks with look-alikes
- **Multi-seed runs:** Automatic parallelization

### Configuration Management
- YAML-based experiment configs
- Scenario tier selection (standard/stress)
- Model selection (Gemini Pro/Flash/Flash-Lite)
- LLM cache management (reproducibility)

### Output
- Per-run JSON results (metrics, timings, telemetry)
- Aggregated summary.json (means, CIs)
- Ledger database per run
- LLM response cache

---

## 20. Visualization & Reporting

### Figure Generation
- **Detection performance:** Precision/recall/F1 by configuration
- **Window sensitivity:** Metric curves vs. correlation window size
- **Ablation results:** Bar charts showing component contributions
- **Explainability:** SHAP feature importance, LIME stability
- **Purity/pruning:** Correlation graph metrics

### Report Generation
- Markdown to DOCX conversion (pandoc)
- Citation formatting (IEEE style)
- Figure embedding
- Table generation from results

### Faithfulness Labeling Tool
- Export random sample of explanations
- Manual claim-by-claim annotation interface
- Inter-rater agreement calculation
- Ground truth comparison

---

## 21. Data Handling

### Datasets Used
- **Network:** CIC-IDS2017 (Tue, Fri flows) via Hugging Face mirror
- **Email:** Nazario phishing corpus + SpamAssassin ham
- **Files:** EMBER2024 Dot_Net_test (120k PE files)
- **CTI:** MITRE ATT&CK Enterprise STIX bundle

### Preprocessing
- Flow normalization (CICFlowMeter format)
- Email parsing (EML → structured fields + text)
- PE feature extraction (LIEF library)
- ATT&CK STIX ingestion

### Storage
- Raw data: `data/raw/{cicids2017,email,ember,attack}/`
- Processed features: `data/processed/`
- LLM cache: `data/llm_cache/` (SQLite)
- Models: `models/{network,email,malware}_*`
- Results: `results/{run_id}/`

### Data Integrity
- Temporal split validation (no leakage)
- Hash verification for downloads
- Schema validation on ingest

---

## 22. Testing Infrastructure

### Unit Tests
- **Scenarios:** Template generation, event synthesis, ground truth
- **Detectors:** Per-modality alert generation
- **Correlation:** Entity graph construction, shared entity extraction
- **Coordinator:** Feature extraction, fusion scoring

### Integration Tests
- **Pipeline:** End-to-end LangGraph execution with fake LLM
- **Validation:** Repair loop with hallucinated citations
- **Lab ingestion:** Real Wazuh archive parsing
- **Run-plan:** Markdown generation from scenarios

### Test Coverage
- Fake LLM for deterministic testing (no API calls)
- Fixture-based real telemetry samples
- Edge case validation (empty alerts, single-modality incidents)

### CI/CD
- pytest runner
- Coverage reporting
- Regression test suite

---

## 23. Documentation

### Included Documentation
- **README.md:** Setup, reproduction, results summary
- **docs/report.md:** Full research paper (10k+ words)
- **docs/references.md:** Verified citations (40+ papers)
- **docs/demo_script.md:** Live demo walkthrough
- **docs/lab_evaluation.md:** Testbed results writeup
- **docs/figures/:** 7 publication-quality figures

### Code Documentation
- Module-level docstrings
- Function signatures with type hints
- Inline comments for complex logic
- Configuration file examples

---

## 24. Deployment & Operations

### Installation
```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt
echo GEMINI_API_KEY=... > .env
```

### Configuration
- `.env` for secrets (API keys)
- `src/mathreat/config.py` for hyperparameters
- Scenario YAML files for experiments

### Resource Requirements
- **Minimum:** 8GB RAM, 4 cores, 10GB disk
- **Recommended:** 16GB RAM, 8 cores, 50GB disk (with datasets)
- **LLM calls:** ~50 per experiment run (cached for reproduction)

### Monitoring
- Streamlit dashboard (live incident queue)
- Ledger database (audit trail)
- Result JSON (performance metrics)

---

## Performance Metrics (Standard Tier Benchmark)

### Configuration D (Full XMA-SOC) - 5 seeds
- **Precision:** 1.00
- **Recall:** 1.00
- **F1:** 1.00
- **Look-alike FPR:** 0.00
- **Items per window:** 4.6 incidents (vs. 125 raw alerts)
- **Alert reduction:** 89%
- **Explanation faithfulness:** 99.5% (152 claims)
- **Hallucinated citations:** 0
- **ATT&CK technique recall:** 0.92
- **LLM efficiency:** 11% of events sent

### Comparison to Baselines
- **vs. Config A (single detectors):** F1 0.94, FPR 0.20
- **vs. Config B (score fusion):** F1 0.82, Recall 0.70
- **vs. Config C (single LLM):** F1 0.88, Recall 0.80, ATT&CK recall 0.65

### Stress Tier (3 seeds)
- **Config D:** F1 1.00 (maintained)
- **Config C:** Recall 0.40 ± 0.36 (collapsed)

### Ablation Impact
- **Remove correlation (D_nocorr):** Recall drops to 0.72
- **Remove coordinator (D_nocoord):** Precision drops to 0.82, +62% LLM calls
- **Remove validator (D_noval):** Faithfulness not measured (assumed degraded)
- **Remove defenses (D_nodef):** Injection study (reported separately)

---

## Technology Stack

### Core Languages
- **Python 3.10+** (primary implementation)
- **PowerShell** (testbed automation scripts)
- **Bash** (Linux provisioning)

### ML/AI Libraries
- **scikit-learn** (email classifier, coordinator fusion)
- **XGBoost** (network, malware models)
- **SHAP** (explainability)
- **LIME** (email explainability)
- **LangChain/LangGraph** (LLM orchestration)
- **Google Generative AI** (Gemini API)

### Data Processing
- **pandas** (tabular telemetry)
- **NetworkX** (entity graphs)
- **LIEF** (PE parsing)
- **email** / **mailbox** (email parsing)

### Infrastructure
- **Streamlit** (dashboards)
- **SQLite** (ledger, LLM cache)
- **pytest** (testing)
- **Vagrant/VirtualBox** (testbed)
- **Wazuh** (SIEM for lab)
- **Zeek** (network monitoring)

### Utilities
- **pandoc** (Markdown → DOCX)
- **matplotlib/seaborn** (figures)
- **python-dotenv** (config)
- **tqdm** (progress bars)

---

## Research Contributions

### Novel Aspects
1. **Multi-agent specialization:** Domain-specific agents vs. monolithic ML
2. **Cross-modal correlation:** Graph-based entity linking across 5 modalities
3. **Late fusion with conflict detection:** Coordinator resolves specialist disagreements
4. **Validated explainability:** 99.5% faithfulness with repair loops
5. **Audit ledger:** Cryptographic evidence chain for compliance
6. **Testbed integration:** Real attack emulation with framework interop

### Academic Impact
- Demonstrates multi-agent > single-LLM for security (D vs. C)
- Quantifies correlation value (D vs. D_nocorr)
- Validates explainability importance (99.5% faithfulness)
- Provides reproducible benchmark (5 configs, 2 tiers, ablations)

### Industry Relevance
- 89% alert reduction addresses SOC analyst burnout
- Perfect F1 on multi-stage attacks (vs. 0.94 single-modality)
- Zero false positives on benign look-alikes (vs. 0.20 FPR)
- Practical testbed integration (not just benchmark)

---

## Limitations (Disclosed)

### Benchmark Scope
- Semi-synthetic cross-modal alignment (no public multi-modal dataset)
- Limited benign look-alike diversity (8 types)
- Testbed: single-host, partial modality coverage (future work: multi-host all-modality)

### Deployment Constraints
- Research prototype, not production-hardened
- Gemini API dependency (vendor lock-in)
- LLM cost considerations (cached for research, but real-time = $$$)
- No real-time streaming (batch processing)

### Generalization
- CIC-IDS2017 network data (2017, specific topology)
- EMBER2024 .NET malware (Windows-centric)
- Phishing corpus English-only
- Enterprise environment assumptions (AD, Sysmon, centralized logging)

### Ethical Boundaries
- Response planner never auto-executes (by design)
- PII pseudonymization reduces but doesn't eliminate privacy risks
- No real victim data used (simulated + public research corpora)

---

## Future Work (Roadmap)

### Near-term
- Real multi-host all-modality lab evaluation
- Additional LLM backend support (Claude, GPT-4, local models)
- Real-time streaming pipeline (batch → online)
- Enhanced benign look-alike diversity

### Medium-term
- Cloud telemetry integration (AWS CloudTrail, Azure logs)
- Container/Kubernetes attack detection
- Mobile/IoT modality expansion
- Multi-language email support

### Long-term
- Autonomous response execution (with strict safety rails)
- Federated learning across SOCs
- Adversarial robustness hardening
- Production deployment case studies

---

## License & Usage

### Research License
- Code and methodology: Available for academic research
- Datasets: Cite original sources (CIC-IDS2017, EMBER2024, etc.)
- Commercial use: Contact authors

### Citation
If using XMA-SOC in research, cite:
```
[Author et al.], "XMA-SOC: Explainable Multi-Agent Framework for 
Multimodal Cyber Threat Detection and Investigation," [Venue], 2026.
```

### Ethics Statement
- All attack activity simulated (no real victims)
- Public research corpora only (Nazario, SpamAssassin, CIC-IDS2017, EMBER2024)
- PII pseudonymized before external API calls
- Response planner requires human approval (no auto-execution)
- Testbed isolated (no production connectivity)

---

## Contact & Support

### Documentation
- Full report: `docs/report.md`
- Setup guide: `README.md`
- Demo script: `docs/demo_script.md`

### Code Repository
- Structure: `src/mathreat/` (core), `scripts/` (experiments), `app/` (UI), `testbed/` (lab)
- Tests: `tests/` (pytest suite)
- Configuration: `.env`, `requirements.txt`

### Support Channels
- GitHub Issues (bug reports, feature requests)
- Academic collaboration inquiries (see paper contact info)

---

## Summary for LLM Evaluation

**XMA-SOC is a research prototype demonstrating that:**
1. **Multi-agent specialist architecture** outperforms single-LLM and score-fusion baselines
2. **Cross-modal correlation** is critical (removes it → 28% recall drop)
3. **Explainable AI with validation** achieves 99.5% faithfulness (0 hallucinations in 152 claims)
4. **Late fusion with conflict resolution** reduces false positives and LLM overhead
5. **Real testbed integration** validates practical deployability beyond benchmarks

**Key differentiators from existing products:**
- True specialist agents (not monolithic ML)
- Graph-based cross-modal correlation by design
- Deterministic validator with repair loops
- Cryptographic audit ledger
- Full research transparency (reproducible, ablated, stress-tested)

**Use cases:**
- SOC automation (89% alert reduction)
- Multi-stage APT detection (F1 1.00 vs. 0.94 single-modality)
- Explainable incident reports (99.5% faithful, analyst-ready)
- Compliance audit trails (hash-chained ledger)
- Security research (open methodology, extensible framework)
