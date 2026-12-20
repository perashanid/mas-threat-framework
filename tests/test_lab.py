"""Lab ingest + ground-truth labelling + an offline (D0) pipeline run on a small realistic export."""
import json
import textwrap

import pytest

from mathreat.coordinator import Coordinator
from mathreat.detectors import run_all
from mathreat.evaluation import scenario_metrics
from mathreat.lab_ingest import Inventory, load_lab, map_flow_columns, to_utc_naive
from mathreat.lab_labels import label_events, load_steps
from mathreat.pipeline import Pipeline, PipelineConfig
from mathreat.scenarios import scenario_truth


def _sysmon(eid, t, **ed):
    return {"timestamp": f"2026-12-04T{t}.000+0000", "agent": {"id": "001", "name": "WIN10", "ip": "10.10.0.21"},
            "decoder": {"name": "windows_eventchannel"},
            "data": {"win": {"system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": str(eid),
                                        "systemTime": f"2026-12-04T{t}.1234567Z", "computer": "WIN10.lab.local"},
                             "eventdata": ed}}}


def _sec(eid, t, user, ip):
    return {"timestamp": f"2026-12-04T{t}.000+0000", "agent": {"id": "001", "name": "WIN10", "ip": "10.10.0.21"},
            "data": {"win": {"system": {"providerName": "Microsoft-Windows-Security-Auditing", "eventID": str(eid),
                                        "systemTime": f"2026-12-04T{t}.0000000Z", "computer": "WIN10"},
                             "eventdata": {"targetUserName": user, "ipAddress": ip, "logonType": "3"}}}}


def _ssh(t, line):
    return {"timestamp": f"2026-12-04T{t}.000+0000", "agent": {"id": "002", "name": "lnx01", "ip": "10.10.0.31"},
            "decoder": {"name": "sshd"}, "full_log": f"Dec  4 {t} lnx01 sshd[812]: {line}"}


@pytest.fixture
def export(tmp_path):
    d = tmp_path / "run01"
    for sub in ("wazuh", "flows", "zeek", "mail/new", "labels"):
        (d / sub).mkdir(parents=True)
    (d / "inventory.json").write_text(json.dumps({"hosts": [
        {"name": "WIN10", "ip": "10.10.0.21", "role": "workstation"},
        {"name": "lnx01", "ip": "10.10.0.31", "role": "server"},
        {"name": "caldera", "ip": "10.10.0.5", "role": "attacker"}]}))
    recs = [
        _sysmon(1, "10:00:05", image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                parentImage=r"C:\Windows\explorer.exe", commandLine="powershell.exe -w hidden -enc SQBFAFgA",
                user=r"WIN10\alice", processId="4000", parentProcessId="3000"),
        _sysmon(1, "10:00:20", image=r"C:\Windows\System32\cmd.exe", parentImage=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                commandLine="cmd.exe /c whoami", user=r"WIN10\alice", processId="4100", parentProcessId="4000"),
        _sysmon(10, "10:01:00", sourceImage=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                targetImage=r"C:\Windows\System32\lsass.exe", grantedAccess="0x1010", sourceProcessId="4000", sourceUser=r"WIN10\alice"),
        _sec(4624, "10:02:00", "WIN10$", "-"),                                   # machine account: skipped
        _sysmon(1, "15:00:00", image=r"C:\Windows\System32\notepad.exe", parentImage=r"C:\Windows\explorer.exe",
                commandLine="notepad.exe report.txt", user=r"WIN10\alice", processId="9000", parentProcessId="3000"),
    ]
    recs += [_sysmon(11, f"10:03:{s:02d}", image=r"C:\Users\alice\AppData\Local\Temp\evil.exe",
                     targetFilename=rf"C:\Users\alice\Documents\f{s}.docx.locked") for s in range(12)]
    recs += [_sec(4625, f"10:05:{s:02d}", "administrator", "10.10.0.31") for s in range(0, 60, 10)]
    recs += [_ssh("11:00:01", "Failed password for invalid user oracle from 10.10.0.5 port 50122 ssh2"),
             _ssh("11:00:09", "Accepted password for backup from 10.10.0.21 port 50200 ssh2")]
    (d / "wazuh" / "archives.json").write_text("\n".join(json.dumps(r) for r in recs) + "\nnot json\n")
    flows = ["Src IP,Dst IP,Dst Port,Timestamp,Flow Duration,Tot Fwd Pkts,TotLen Fwd Pkts,Init Fwd Win Byts,Fwd Header Len"]
    flows += [f"10.10.0.21,10.10.0.5,443,04/12/2026 10:{m:02d}:30 AM,250000,4,800,8192,80" for m in (0, 1, 2, 3)]
    flows += ["10.10.0.21,10.10.0.31,22,04/12/2026 11:00:00 AM,90000,10,1500,64240,200"]
    (d / "flows" / "flows.csv").write_text("\n".join(flows) + "\n")
    (d / "zeek" / "dns.log").write_text(json.dumps({"ts": 1796378400.0, "id.orig_h": "10.10.0.21", "id.resp_h": "10.10.0.1",
                                                    "query": "update.lab.example", "answers": ["10.10.0.5"]}) + "\n")
    (d / "mail" / "new" / "1.eml").write_text(textwrap.dedent("""\
        From: IT Support <helpdesk@secure-login.top>
        To: alice@lab.local
        Subject: Password expires today
        Date: Fri, 04 Dec 2026 09:55:00 +0000
        Content-Type: text/plain

        Your password expires today. Verify your account now: http://10.10.0.5/login
        """))
    (d / "labels" / "atomic.csv").write_text(
        "Execution Time (UTC),Execution Time (Local),Technique,Test Number,Test Name,Hostname,IP Address,Username,GUID,ProcessId,ExitCode\n"
        "2026-12-04T10:00:00Z,2026-12-04T10:00:00,T1059.001,1,PowerShell test,WIN10,10.10.0.21,alice,g1,4000,0\n"
        "2026-12-04T10:00:50Z,2026-12-04T10:00:50,T1003.001,2,LSASS access test,WIN10,10.10.0.21,alice,g2,4000,0\n")
    (d / "labels" / "benign_activities.csv").write_text("kind,host,start,end,name\nbackup,lnx01,2026-12-04T10:59:00Z,2026-12-04T11:05:00Z,nightly backup\n")
    return d


def test_timestamps():
    assert to_utc_naive("2026-12-04T10:00:00.1234567Z").isoformat() == "2026-12-04T10:00:00.123456"
    assert to_utc_naive("2026-12-04T12:00:00.000+0200").hour == 10
    assert to_utc_naive("04/12/2026 01:02:03 PM").isoformat() == "2026-12-04T13:02:03"
    assert to_utc_naive(1796378400).year == 2026


def test_flow_column_mapping_covers_all_spellings():
    feats = ["Total Fwd Packets", "Init_Win_bytes_forward", "Flow Bytes/s", "Fwd Header Length", "Fwd Header Length.1"]
    for hdr in (["Tot Fwd Pkts", "Init Fwd Win Byts", "Flow Byts/s", "Fwd Header Len"],          # Java v4
                ["tot_fwd_pkts", "init_fwd_win_byts", "flow_byts_s", "fwd_header_len"],          # Python cicflowmeter
                ["Total Fwd Packets", "Init_Win_bytes_forward", "Flow Bytes/s", "Fwd Header Length"]):  # CIC-IDS2017
        fmap, _, missing = map_flow_columns(hdr + ["Src IP", "Timestamp"], feats)
        assert len(fmap) == 4 and missing == []


def test_ingest(export):
    ev, rep = load_lab(export, run_id="R1")
    by_type = {}
    for e in ev:
        by_type.setdefault((e.modality, e.event_type), []).append(e)
    assert len(by_type[("host", "process_start")]) == 3
    assert by_type[("host", "process_access")][0].details["target"] == "lsass.exe"
    fa = by_type[("host", "file_activity")][0]
    assert fa.details["count"] == 12 and fa.details["new_extension"] == ".locked"
    assert len(by_type[("auth", "login_failure")]) == 7                 # 6 Windows + 1 ssh
    assert rep.skipped["auth_machine_or_service_account"] == 1 and rep.skipped["wazuh_bad_json"] == 1
    fl = by_type[("network", "flow")][0]
    assert fl.host == "WIN10" and fl.features["Fwd Header Length.1"] == 80 and fl.details["bytes_out"] == 800
    assert rep.net_features_mapped == 6 and rep.net_features_expected == 77
    assert by_type[("network", "dns_query")][0].details["answer"] == "10.10.0.5"
    mail = by_type[("email", "email_delivered")][0]
    assert mail.user == "alice" and mail.details["urls"] == ["http://10.10.0.5/login"]
    assert all(e.scenario_kind == "background" and not e.is_malicious for e in ev)
    assert [e.event_id for e in ev] == sorted(e.event_id for e in ev)


def test_labels_lineage_c2_and_benign(export):
    ev, _ = load_lab(export, run_id="R1")
    steps = load_steps(export / "labels", "R1")
    prov = label_events(ev, steps, Inventory.load(export / "inventory.json"))
    get = lambda pred: [e for e in ev if pred(e)]
    ps = get(lambda e: e.event_type == "process_start" and e.details["process"] == "powershell.exe")[0]
    assert ps.is_malicious and ps.technique == "T1059.001" and ps.stage == "execution"
    cmd = get(lambda e: e.details.get("process") == "cmd.exe")[0]
    assert cmd.is_malicious                                                  # child of the executor pid
    acc = get(lambda e: e.event_type == "process_access")[0]
    assert acc.is_malicious and acc.technique == "T1003.001"           # credited to the later step, same pid
    assert not get(lambda e: e.details.get("process") == "notepad.exe")[0].is_malicious   # hours later: background
    c2 = get(lambda e: e.event_type == "flow" and e.dst_ip == "10.10.0.5")
    assert c2 and all(e.is_malicious and e.stage == "c2" for e in c2)
    assert prov["lineage"] >= 3 and prov["c2_channel"] >= 4
    ssh_ok = get(lambda e: e.event_type == "login_success" and e.user == "backup")[0]
    assert ssh_ok.scenario_id == "R1-BEN-01" and not ssh_ok.is_malicious
    scen = scenario_truth(ev)
    assert scen["R1-ATK-01"]["is_attack"] and not scen["R1-BEN-01"]["is_attack"]


def test_detectors_and_offline_pipeline_on_lab_events(export):
    ev, _ = load_lab(export, run_id="R1")
    label_events(ev, load_steps(export / "labels", "R1"), Inventory.load(export / "inventory.json"))
    pub = [e.public() for e in ev]
    assert all("is_malicious" not in p for p in pub)
    f = {(x.agent, x.label) for x in run_all(pub) if x.is_alert}
    assert ("host", "encoded_hidden_powershell") in f and ("host", "lsass_memory_access") in f
    assert any(a == "auth" for a, _ in f) and any(a == "email" for a, _ in f)
    out = Pipeline(Coordinator.load(), None, PipelineConfig(use_llm=False, label="D0")).run(pub)
    assert out["incidents"]
    truth, scen = {e.event_id: e for e in ev}, scenario_truth(ev)
    flagged = [r["incident"]["event_ids"] for r in out["incidents"] if r["final_verdict"] == "malicious"]
    m = scenario_metrics(flagged, truth, scen)
    assert 0.0 <= m["precision"] <= 1.0 and 0.0 <= m["recall"] <= 1.0


def test_caldera_report_operation_window_labels_late_beacons(export):
    """Caldera agents beacon for the whole operation, not only during steps."""
    rep = {"name": "op1", "start": "2026-12-04T09:59:00Z", "finish": "2026-12-04T10:30:00Z",
           "host_group": [{"paw": "abc", "host": "WIN10", "host_ip_addrs": ["10.10.0.21"]}],
           "steps": {"abc": {"steps": [{"ability_id": "x", "name": "discovery", "pid": 4000,
                                        "attack": {"technique_id": "T1082", "tactic": "discovery"},
                                        "run": "2026-12-04T10:00:00Z", "finish": "2026-12-04T10:00:10Z"}]}}}
    (export / "labels" / "atomic.csv").unlink()
    (export / "labels" / "op1.json").write_text(json.dumps(rep))
    flows = (export / "flows" / "flows.csv").read_text().replace(" 10:03:30 AM", " 10:25:00 AM")
    (export / "flows" / "flows.csv").write_text(flows)
    ev, _ = load_lab(export, run_id="R2")
    steps = load_steps(export / "labels", "R2")
    assert steps[0].stage == "discovery" and steps[0].op_window
    label_events(ev, steps, Inventory.load(export / "inventory.json"))
    late = [e for e in ev if e.event_type == "flow" and e.ts.endswith("10:25:00")][0]
    assert late.is_malicious and late.stage == "c2" and late.scenario_id == "R2-ATK-01"


def test_ssh_invalid_user_format_from_real_wazuh(tmp_path):
    """Real sshd brute-force against non-existent accounts logs 'Invalid user X from Y' (not 'Failed
    password'); Wazuh extracts srcip. Found on a live lab host; the adapter must ingest it as a failure."""
    import json as _json
    from mathreat.lab_ingest import read_wazuh, Inventory, IngestReport
    rec = {"timestamp": "2026-12-04T09:03:58+0000", "agent": {"id": "000", "name": "siem", "ip": "10.10.0.10"},
           "decoder": {"name": "sshd"}, "data": {"srcip": "127.0.0.1"},
           "full_log": "Dec 04 09:03:58 vagrant sshd[70606]: Invalid user attacker from 127.0.0.1 port 60162"}
    p = tmp_path / "archives.json"
    p.write_text(_json.dumps(rec) + "\n")
    rep = IngestReport()
    evs = read_wazuh(p, Inventory(), rep)
    assert len(evs) == 1
    e = evs[0]
    assert e.modality == "auth" and e.event_type == "login_failure"
    assert e.user == "attacker" and e.src_ip == "127.0.0.1"
