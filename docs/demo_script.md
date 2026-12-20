# Demo script (≈ 10 minutes)

**Setup before the session:** results are pre-computed (`results/raw/`), LLM responses are cached, and
the dashboard runs offline: `.venv/Scripts/streamlit run app/dashboard.py`. Keep `docs/figures/` open in a
second window.

## 1. The problem (1 min)
Show `fig1_architecture.png`. "A phishing e-mail, a dropped binary, a beacon and a lateral logon land in four
different tools. Each tool sees one weak signal, and none of them explains itself. We built specialist agents
per modality, fuse them, and force every explanation to point at raw evidence."

## 2. Real data, honest detectors (1.5 min)
Show `fig2_detectors_real_data.png` and `fig6_shap_global.png`.
* Each specialist is trained on a public dataset (CIC-IDS2017, Nazario + SpamAssassin, EMBER2024, with a temporal split for malware).
* Point out the explainability findings: SHAP ranks `Init_Win_bytes_forward` first, a known CIC-IDS2017
  artefact. The e-mail model's explanations exposed the corpus owner's mailbox name as a shortcut, which we removed
  (report §5.1). "Explainability is not decoration: it caught two dataset shortcuts."

## 3. Dashboard walk-through (4 min)
1. Sidebar: select run `D_s0`, then point at scenario F1, faithfulness and **ledger hash chain: intact**.
2. Incident queue: sort by P(attack) and point out the `decided_by` column (coordinator vs investigation agent).
3. Open the phishing → lateral-movement incident:
   * **Report** tab: each claim carries ✅/❌ and its cited event IDs. Mention the claims the validator rejected on
     the first pass and the repair loop that fixed them.
   * **Timeline & ATT&CK**: kill-chain order with technique names from the local MITRE knowledge base.
   * **Evidence**: open the beacon flow and show the SHAP bar chart and the periodicity rule
     (`cv=0.01, interval=120s`). Open the e-mail and show its token contributions. Open the file and show its SHAP values and capa techniques.
   * **Agents & conflicts**: the coordinator's per-agent contributions, plus any conflict (for example a file judged benign
     whose execution the host agent flagged).
   * **Response**: allowlisted actions, all `pending_approval`, and one high-impact action gated to tier-2.
   * **Audit trail**: expand an `llm_call` row and show the pseudonymised prompt (USER_07, HOST_07 instead of real names).
4. Open an injected incident and show the `SECURITY_WARNING` field and that the verdict stayed malicious.
5. Open the authorised-scanner look-alike: the network agent fired, but the coordinator and investigation agent
   dismissed it as benign.
6. **Analyst decision** tab: mark an incident, then press *Recalibrate coordinator*.

## 4. Results (2.5 min)
* `fig3_configurations.png`: A has high recall but many false alerts; B is precise but misses chains; C (one LLM) …;
  D is the best balance. Quote the numbers from report Table 4.
* `fig7_ablations.png`: remove the validator and faithfulness drops; remove the defence and see the injection effect;
  remove correlation and recall/purity drop.
* `fig4_window_sensitivity.png` and `fig5_feedback_loop.png` show one design tradeoff and the human-in-the-loop gain.

## 5. Limitations (1 min)
Semi-synthetic alignment, rule-based host/auth agents (no Wazuh lab), small LLM sample, a single LLM family, and
residual dataset artefacts. Everything is reproducible from the repository, with cached LLM calls.
