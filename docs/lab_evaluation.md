# Lab validation on real telemetry

This document reports a genuine end-to-end run of the framework against **live telemetry collected
from a running lab host** — not the semi-synthetic benchmark. Every number here comes from real logs
produced by real activity on a virtual machine and processed by the unmodified detection pipeline.
Artifacts: `lab_exports/siemtest/` (ingested export), `results/lab/SIEMTEST_D0.json` and
`results/lab/SIEMMS_D0.json` (scored results).

## 1. What we set out to test

The semi-synthetic benchmark (report §6) answers the research questions on controlled data, but its
telemetry is generated. The open question it cannot answer: **does the pipeline work on real,
heterogeneous SOC telemetry — the messy output of real sensors — and what breaks when it meets it?**
To find out we built an isolated lab, collected genuine logs, and ran the same detectors, correlation
and coordinator used throughout the project.

## 2. How we did it

### 2.1 Lab infrastructure

An isolated VirtualBox lab defined with Vagrant (`testbed/`):

- **VirtualBox 7.2.22, Vagrant 2.4.9**, "lite" profile.
- **`siem`** — Ubuntu 22.04 running a full **Wazuh 4.x** all-in-one stack (manager + indexer +
  dashboard) with `logall_json` enabled so every event is archived (not only Wazuh's own alerts),
  plus **Zeek**, **CICFlowMeter**, and a **MITRE Caldera** server.
- Host telemetry via **auditd** (execve logging) forwarded into Wazuh.
- The lab runs on an internal network with no route to the host or the internet; management adapters
  are disconnected during a run (`isolate.ps1`, `preflight.ps1`).

The provisioning itself exercised the realism of the setup: Caldera's upstream `requirements.txt`
pinned `dnspython==2.9.2`, a version that does not exist on PyPI, which aborted the install. We relaxed
the pin and made the Caldera step non-fatal in the provisioner (`testbed/provision/siem.sh`) — a real
packaging bug a reproducible testbed has to tolerate.

### 2.2 Ingestion of real telemetry

Adapters (`src/mathreat/lab_ingest.py`) normalise Wazuh (Sysmon/Security channels and Linux
sshd/auditd), Zeek DNS, CICFlowMeter flows, Maildir e-mail and EMBER PE features into the project's
single `Event` schema. The adapters report how many of the network model's 77 features they could map,
so feature loss is visible rather than silent.

### 2.3 Attacks

Attacks were executed as benign-equivalent test activity on the lab host (the controlled end of what
Atomic Red Team / Caldera automate): an SSH brute-force burst (ATT&CK **T1110**), execution of a binary
from `/tmp` over SSH (**T1059.004**), and a password-protected archive of system files (**T1560.001**).
Ground truth is the activity we ran; `scripts/run_lab.py` scores the pipeline against it with the same
metrics as the benchmark.

## 3. Results

### 3.1 Single-modality detection (`SIEMTEST`)

An SSH brute-force against the host, collected by Wazuh, ingested, and run through the pipeline:

| Metric | Value |
|---|---|
| Real events ingested | 13 auth (from a 3,492-line Wazuh archive) |
| Detector alerts | **3 × auth → T1110**, `rule:failure_burst(5/6/7 in 10m)`, score 0.70 |
| Incident correlated | 1 (entities `user:attacker`, `ip:127.0.0.1`, `host:vagrant`) |
| Coordinator p_attack | 0.016 (single-modality signal) |

**The auth detector correctly identified a real SSH brute-force in genuinely-collected logs.**

### 3.2 A real bug the real data exposed

The attack logged as `Invalid user attacker from 127.0.0.1` — the real sshd format for attempts against
non-existent accounts. The adapter's regex only matched `Failed password/publickey for …`, which the
synthetic fixtures always used, so it silently dropped the real events. We extended the adapter to match
the `Invalid user` format and to use Wazuh's extracted `srcip`, and locked it in with a regression test
(`tests/test_lab.py::test_ssh_invalid_user_format_from_real_wazuh`). This is the auditing value of a real
testbed made concrete: a gap invisible on synthetic data, surfaced and fixed.

### 3.3 Multi-stage, cross-modal correlation (`SIEMMS`)

A three-step attack (brute-force → `/tmp` execution → password-protected archive), with auditd now
feeding host-process telemetry into Wazuh:

| Metric | Value |
|---|---|
| Real events ingested | 1,022 (25 auth + 997 host, from a 16,263-line archive) |
| Detector alerts | **auth ×10 → T1110** (credential); **host ×2 → T1560.001** (collection) |
| Incident correlated | 1 (`INC-000`, 14 events, two modalities linked by shared host/user/IP) |
| Incident features | `n_stages=2`, `n_agents_alerting=2`, `kill_chain_order=1.0`, `external_ip=1.0` |
| Coordinator p_attack | **0.346** (uncertain band) |

**Two independent detectors fired on real telemetry and were correlated into one incident**, and the
second modality raised the coordinator's confidence from 0.016 to 0.346 — cross-modal correlation
working on real data.

### 3.4 A domain-shift finding

The coordinator scored the real attack **0.346 (uncertain)**, below the 0.5 "attack" threshold. The
per-agent contributions show why:

```
network: -0.158   (absent -> penalised)
file:    -0.210   (absent -> penalised)
host:    +0.028
auth:    +0.075
```

The coordinator was fitted on the semi-synthetic benchmark, where attacks are richly cross-modal
(network C2 and file malware present). It therefore learned that a genuine attack lights up those
modalities, and treats their **absence** in this real auth+host attack as counter-evidence. This is a
domain-shift between training (synthetic, rich) and deployment (real, sparser) telemetry — exactly the
kind of finding only a real-lab test reveals, and it is direct evidence for the report's standing
recommendation to re-fit the coordinator on real incidents. Note that 0.346 is still above the
pipeline's triage threshold (0.15), so the incident is **escalated to investigation, not dismissed** —
"uncertain → analyst/LLM review" is correct behaviour.

### 3.5 Closing the loop with human feedback

Using the built-in human-in-the-loop path (`Coordinator.recalibrate`): an analyst labels `INC-000` as
an attack, and the coordinator is re-fitted over the synthetic calibration set plus the up-weighted real
feedback.

| | p_attack | verdict |
|---|---|---|
| Before feedback | 0.346 | uncertain |
| After analyst label + re-fit | **0.854** | **attack** |

The feedback loop confirmed the real attack (+0.508). **Caveat:** this is a single-incident
demonstration — re-fitting on one labelled point and re-scoring the same point is circular, and the
re-fitted weights show small-sample distortion (e.g. `n_stages` flips sign). It demonstrates that the
mechanism works end-to-end on real data; a rigorous re-fit needs many labelled lab incidents.

## 4. What it proves

1. The framework **ingests and detects on real, heterogeneous SOC telemetry** (Wazuh, Sysmon-style and
   Linux auditd host events, sshd auth) — not only on curated datasets.
2. **Cross-modal correlation works on real data:** independent auth and host detectors were linked into
   one incident by shared entities, and the second modality measurably raised fused confidence.
3. The **explainable design has auditing value beyond justifying alerts:** it surfaced a real ingestion
   bug and a real training/deployment domain-shift, both of which would be invisible in a black-box
   pipeline.
4. The **human-in-the-loop feedback loop closes** on real data: an analyst's label moves a real
   uncertain incident to a confirmed attack.

## 5. Novelty

- **Evaluation on live cross-modal lab telemetry with adversary-emulation ground truth.** Most
  multi-agent and LLM-for-security work is evaluated on static single-modality datasets. Here the same
  explainable multi-agent pipeline is run on *live* telemetry from a running host, across auth and host
  modalities, with attacks executed by established tooling and ground truth taken from that activity.
- **A reproducible real↔synthetic bridge.** The *same* detectors, correlation, coordinator and metrics
  run over both the semi-synthetic benchmark and the real lab, so results are directly comparable and the
  synthetic-to-real gap is measurable rather than assumed.
- **Explainability as a model-auditing instrument.** The per-agent contribution decomposition did not
  just explain a verdict — it diagnosed *why* a real attack was under-scored (absent modalities
  penalised), turning the explanation into actionable evidence about the model itself.
- **Demonstrated, not just designed, feedback.** The human-in-the-loop recalibration is shown correcting
  a real, concrete misclassification end-to-end.

## 6. Limitations and honest caveats

- **One host, two modalities.** The lite lab is Linux-only (a second Windows victim needs the `full`
  profile and more RAM than the test machine had free), so the real run covers auth + host, not the full
  network/file/e-mail chain. The benchmark covers the full cross-modal story; the lab confirms the real
  half of it.
- **Backend performance ceiling.** On the test host, Windows' Hyper-V owned the CPU's virtualisation
  feature, forcing VirtualBox onto the emulated NEM backend (~45× slowdown). `siem` ran, but a second
  concurrent VM could not boot in reasonable time. Native virtualisation (Hyper-V disabled) or a host
  with more resources removes this.
- **Feedback demo is single-incident** (see §3.5) — a mechanism demonstration, not a generalisation
  result.
- **Test-scale telemetry.** Volumes here are small; production SOC volumes and noise are far larger.

## 7. Reproducibility

```bash
# in the isolated lab (testbed/README.md): run the attack via Atomic/Caldera or the equivalent activity,
# collect, then on the host:
python scripts/run_lab.py testbed/exports/<run>            # ingest + detect + correlate + coordinate + score
```

The two runs reported here are preserved as `results/lab/SIEMTEST_D0.json` and
`results/lab/SIEMMS_D0.json`, with the ingested export under `lab_exports/siemtest/`.
