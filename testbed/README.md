# Attack-simulation testbed

An isolated virtual lab for testing the framework end to end on **real telemetry**. Real attack
techniques come from established adversary-emulation frameworks (**Atomic Red Team** and **MITRE
Caldera**). Real host, authentication, network and mail logs are collected (Wazuh, Sysmon, auditd, Zeek,
CICFlowMeter, postfix). The pipeline is then scored against ground truth taken from the frameworks' own
execution logs.

```
                 internal network "mathreat-lab" 10.10.0.0/24  (no route to host / LAN / internet)
   ┌──────────────────────────┐     ┌───────────────────────┐     ┌──────────────────────────┐
   │ siem   10.10.0.10        │     │ WIN10  10.10.0.21     │     │ lnx01  10.10.0.31        │
   │ Wazuh manager (archives) │◄────│ Sysmon + Wazuh agent  │     │ sshd, postfix (Maildir)  │
   │ tcpdump → Zeek, CICFlow  │◄────│ Atomic Red Team       │────►│ auditd + Wazuh agent     │
   │ Caldera server (C2)      │────►│ Caldera agent         │     │                          │
   └──────────────────────────┘     └───────────────────────┘     └──────────────────────────┘
        └── /vagrant/exports/<run>/  (VirtualBox shared folder, not the network) ──► run_lab.py
```

## Safety rules (non-negotiable)

1. **Unplug before every run.** `powershell -File isolate.ps1 off` disconnects every lab VM's NAT
   adapter. The lab then has only the internal network, which reaches nothing outside the lab. Check
   with `isolate.ps1 status` (`cableconnected1="off"`).
2. **Snapshot before every run**, and restore after: `vagrant snapshot save clean` /
   `vagrant snapshot restore clean`.
3. Use only the frameworks' published tests and abilities, never real malware. Atomic Red Team tests are
   designed to be detectable and to clean up after themselves (`-Cleanup`).
4. Keep anything produced in the lab inside the lab. Telemetry leaves only through the shared folder.
5. Fetch test prerequisites (`-GetPrereqs`) while the VMs are still online. After isolation, nothing
   can be downloaded.

## Requirements

* VirtualBox 7 and Vagrant 2.4 on the host.
* RAM: `lite` profile ≈ 5 GB of VMs (siem + lnx01); `full` ≈ 9 GB (+ WIN10). On a 16 GB host, close other
  applications for `full`.
* About 60 GB of disk (the Windows box image is large).

## Bring-up

```powershell
cd testbed
$env:LAB_PROFILE="full"; vagrant up          # or "lite" for the Linux-only scenarios
vagrant ssh siem -c "sudo cat /root/wazuh-passwords.txt"   # Wazuh dashboard: https://localhost (from siem)
# on WIN10 (console), fetch prerequisites for the planned tests while still online:
#   Invoke-AtomicTest T1059.001 -GetPrereqs   (repeat per technique in the test plan)
vagrant snapshot save clean
```

Before the first run, start Caldera on siem (`cd /opt/caldera && .venv/bin/python server.py --build`).
Change its default credentials in `conf/local.yml`. Then deploy a Caldera agent on WIN10 with the
one-liner from the Caldera UI (Agents → Deploy), pointed at `http://10.10.0.10:8888`.

## One run, step by step

The attacks themselves are executed by **Caldera** (its web UI on `siem`, `http://10.10.0.10:8888`) and
**Atomic Red Team** (`Invoke-AtomicTest` on WIN10) — the established tools, through their own interfaces.
This project does not launch them; it ingests their logs and scores the detectors. Design a scenario in the
Scenario Lab console (`app/simulator.py`) and download its run-plan to decide which techniques to run.

| # | Where | What |
|---|---|---|
| 1 | host | `vagrant snapshot restore clean`, then `powershell -File isolate.ps1 off` |
| 2 | host | **`powershell -File preflight.ps1` — must PASS (lab proven isolated) before any attack.** |
| 3 | siem | `sudo lab-capture start run01` (records the run start; captures all lab traffic) |
| 4 | lab | Wait ≥ 2 h, or run normal activity, so the auth baseline learns who logs on where (`--baseline-hours`) |
| 5 | lab | Benign look-alikes (see test plan). Log each in `labels/benign_activities.csv` (template in `templates/`) |
| 6 | WIN10 | Atomic tests **with logging**: `Invoke-AtomicTest T1059.001 -TestNumbers 1 -ExecutionLogPath C:\vagrant\exports\run01\labels\atomic.csv` |
| 6' | Caldera UI | Or run an operation with a built-in adversary profile. Afterwards: Operations → Download report (JSON) → save to `exports/run01/labels/` |
| 7 | siem | E-mail via `replay_mail.py` (below), interleaved with the attack, if the scenario starts with phishing |
| 8 | siem | `sudo lab-collect run01` (stops the capture; writes wazuh/, zeek/, flows/, inventory.json) |
| 9 | lnx01 | `sudo lab-collect-mail run01` |
| 10 | host | **`python scripts/verify_collection.py exports/run01` — confirm telemetry landed BEFORE teardown** |
| 11 | host | `powershell -File isolate.ps1 on`; Atomic `-Cleanup`; `vagrant snapshot restore clean` |
| 12 | host | `python scripts/run_lab.py testbed/exports/run01` (D0) and `... --llm` (D) |

Steps 2 and 10 are the safety and completeness gates: the preflight refuses to proceed unless every VM
proves from the inside that it cannot reach the internet, and `verify_collection.py` tells you whether a run
is worth scoring while the VMs are still up to re-collect. Neither launches anything.

E-mail delivery uses only messages from the **public research corpora** (test split) or benign mail, sent to
lab mailboxes:
`python3 /vagrant/scripts/replay_mail.py --dir <eml folder> --to alice@lab.local --n 1`. The script
refuses non-lab recipients and non-private servers.

Optional file modality: run `scripts/extract_pe_features.py` inside the lab over the files a run dropped.
It writes `files/pe_features.jsonl`.

## Test plan (mirrors the benchmark's scenario families)

Pick concrete tests with `Invoke-AtomicTest <T-id> -ShowDetailsBrief`, or with Caldera's built-in
adversary profiles. Record which ones you ran; the execution logs are the ground truth.

| Scenario | Techniques (ATT&CK) | Framework | Benchmark template it mirrors |
|---|---|---|---|
| Phishing → execution → credential access → C2 | replayed phishing mail, T1204.002, T1059.001, T1003.001, Caldera agent C2 (T1071.001) | Atomic + Caldera | `phish_link_lateral` |
| Lateral movement with harvested credentials | first-time SSH logon WIN10 → lnx01 (T1078, T1021.004), T1082 discovery | Caldera / manual | `phish_link_lateral` |
| Ransomware-style impact | T1490 (shadow-copy deletion), T1486 on a test folder, T1560.001 | Atomic | `attachment_ransomware` |
| Credential brute force → exfiltration (Linux) | T1110.001 against lnx01 sshd, T1560.001, T1041 | Atomic (Linux) / Caldera | `ssh_bruteforce_exfil` |
| Benign look-alikes | software install with change ticket, authorised nmap scan, forgotten password, backup, admin remote session | manual | the benchmark's 8 benign kinds |

## What `run_lab.py` reports

`results/lab/<run>_<D0|D>.json` holds:
* **Ingest report:** events per source, skipped records by reason, and network model features mapped
  (for example `6/77`). Missing features are fed to the model as 0, so treat low coverage as a validity
  problem, not a footnote.
* **Label provenance:** how many labels come from process lineage, the C2 channel and time windows.
* **Scenario metrics:** the same `scenario_metrics` and `correlation_metrics` as the semi-synthetic
  benchmark, so results are directly comparable.
* **Per-step detection:** for each executed attack step, whether its telemetry was alerted and whether it
  fell inside a flagged incident, plus a per-technique breakdown. This matters because single Atomic
  tests have one stage, while scenario recall needs evidence from two.

## Known validity issues (state them when reporting lab results)

* **Label noise.** Time-window labels also catch unrelated events on the same host. Lineage labels need
  the executor PID (Atomic CSV `ProcessId`, Caldera `pid`). Report the provenance shares.
* **Feature shift.** The network model was trained on Java-CICFlowMeter features from CIC-IDS2017. The lab
  uses the Python port, and real lab traffic differs. Expect lower network precision until the model is
  re-trained or recalibrated on lab benign traffic.
* **The coordinator was fitted on the semi-synthetic benchmark.** Re-fit it on labelled lab incidents
  before comparing configurations (`Coordinator.recalibrate`, or the dashboard feedback loop).
* **siem has two roles.** It is the Caldera C2 server (labelled attacker in `inventory.json`) *and* the
  Wazuh manager. Wazuh agent traffic is excluded from capture, but other benign traffic to siem during an
  operation would be labelled C2. With RAM to spare, a separate attacker VM is cleaner.
* **Rules meet reality.** The host and auth rules were written against synthetic events. Some, such as
  `sshd_shell_runs_binary_from_tmp`, expect a parent relation that auditd reports differently. A lab run
  measures exactly this gap; do not tune rules on the runs you report.
* **Clock skew breaks labels.** All VMs use UTC and sync to siem; check with `chronyc tracking` and
  `w32tm /query /status`.
