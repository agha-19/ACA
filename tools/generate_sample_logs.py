from __future__ import annotations

import csv
import io
import json
import random
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sample_stories as st  # noqa: E402
from sample_stories import Event, HOST_IPS  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "data" / "sample_logs"
BASE = datetime(2026, 8, 3, 6, 0, tzinfo=timezone.utc)


def rng_for(name: str) -> random.Random:
    return random.Random(zlib.crc32(name.encode()))


def iso_z(t: datetime, micro: bool = False) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if micro else t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ Windows XML
def _xml_event(t, host, provider, eid, data):
    items = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in data.items() if v not in (None, ""))
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="{provider}"/><EventID>{eid}</EventID><TimeCreated SystemTime="{iso_z(t, True)}"/>'
            f'<Computer>{host}.corp.local</Computer></System><EventData>{items}</EventData></Event>')


def render_windows(events: List[Event]) -> str:
    sec, sysmon = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon"
    out = []
    for e in sorted(events, key=lambda x: x["t"]):
        t, h, u, k = e["t"], e["host"], e["user"], e["kind"]
        if k == "logon_fail":
            out.append(_xml_event(t, h, sec, 4625, dict(TargetUserName=u, IpAddress=e.get("src"), LogonType=e.get("ltype", 3), Status="0xc000006d")))
        elif k == "logon_ok":
            out.append(_xml_event(t, h, sec, 4624, dict(TargetUserName=u, IpAddress=e.get("src"), LogonType=e.get("ltype", 3), WorkstationName=h)))
        elif k == "proc":
            out.append(_xml_event(t, h, sec, 4688, dict(SubjectUserName=u, NewProcessName=e["image"], CommandLine=e["cmd"], ParentProcessName=e.get("parent"))))
        elif k == "ps_block":
            out.append(_xml_event(t, h, "Microsoft-Windows-PowerShell", 4104, dict(ScriptBlockText=e["text"], User=u)))
        elif k == "reg_set":
            out.append(_xml_event(t, h, sysmon, 13, dict(Image=e["image"], TargetObject=e["key"], Details=e["value"], User=u)))
        elif k == "lsass_access":
            out.append(_xml_event(t, h, sysmon, 10, dict(SourceImage=e["image"], TargetImage="C:\\Windows\\System32\\lsass.exe", GrantedAccess="0x1410", User=u)))
        elif k == "share":
            out.append(_xml_event(t, h, sec, 5140, dict(SubjectUserName=u, IpAddress=e.get("src"), ShareName=e["share"], ShareLocalPath=e.get("path"))))
        elif k == "svc_install":
            out.append(_xml_event(t, h, "Service Control Manager", 7045, dict(ServiceName=e["name"], ImagePath=e["path"])))
        elif k == "log_clear":
            out.append(_xml_event(t, h, "Microsoft-Windows-Eventlog", 1102, dict(SubjectUserName=u)))
        elif k == "net_conn":
            out.append(_xml_event(t, h, sysmon, 3, dict(Image=e["image"], User=u, SourceIp=e.get("src"), DestinationIp=e["dst"], DestinationPort=e["dport"])))
        elif k == "kerb":
            out.append(_xml_event(t, h, sec, 4769, dict(TargetUserName=u, ServiceName=e["svc"], TicketEncryptionType=e["enc"], IpAddress=e.get("src"))))
        elif k == "sched":
            out.append(_xml_event(t, h, sec, 4698, dict(SubjectUserName=u, TaskName=e["task"])))
        elif k == "file_create":
            out.append(_xml_event(t, h, sysmon, 11, dict(Image=e["image"], TargetFilename=e["path"], User=u)))
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ EDR JSON
def render_edr(events: List[Event], rng: random.Random) -> str:
    lines = []
    for e in sorted(events, key=lambda x: x["t"]):
        k, h, u = e["kind"], e["host"], e["user"]
        doc = {"ts": iso_z(e["t"], True), "sensor_id": f"edr-{abs(hash(h)) % 900 + 100}", "hostname": h, "username": u or "SYSTEM"}
        if k == "proc":
            doc.update(event_type="process_create", process=dict(name=e["image"].rsplit("\\", 1)[-1], pid=rng.randint(1000, 9000),
                       command_line=e["cmd"], parent_name=e.get("parent", "").rsplit("\\", 1)[-1]))
        elif k in ("logon_ok", "logon_fail"):
            doc.update(event_type="logon_success" if k == "logon_ok" else "logon_failure",
                       network=dict(src_ip=e.get("src") if e.get("src") != "-" else None, dst_ip=HOST_IPS.get(h)))
            if k == "logon_fail" and e.get("src") in (st.ATTACKER, st.ATTACKER_2):
                doc["detection"] = dict(name="Brute force authentication attempts detected", severity="medium", description="Repeated failed logons from one source")
        elif k == "ps_block":
            doc.update(event_type="script_block", process=dict(name="powershell.exe", command_line=e["text"], parent_name="cmd.exe"))
        elif k == "reg_set":
            doc.update(event_type="registry_set", registry=dict(key=e["key"], value=e["value"]), process=dict(name=e["image"].rsplit("\\", 1)[-1]))
        elif k == "lsass_access":
            doc.update(event_type="process_access", process=dict(name=e["image"].rsplit("\\", 1)[-1]),
                       detection=dict(name="LSASS Memory Dump Attempt", severity="high", description="Process opened lsass.exe with dump-capable access"))
        elif k == "share":
            doc.update(event_type="share_access", file=dict(path=e["share"], action="read"), network=dict(src_ip=e.get("src"), dst_ip=HOST_IPS.get(h)))
        elif k == "svc_install":
            doc.update(event_type="service_install", registry=dict(key=f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{e['name']}", value=e["path"]))
            if any(x in e["path"].lower() for x in ("programdata", "temp")):
                doc["detection"] = dict(name="Service installed with suspicious binary path", severity="high", description=e["path"])
        elif k == "log_clear":
            doc.update(event_type="log_cleared", detection=dict(name="Audit log cleared", severity="high", description="The audit log was cleared by the user"))
        elif k == "net_conn":
            doc.update(event_type="network_connect", process=dict(name=e["image"].rsplit("\\", 1)[-1]),
                       network=dict(src_ip=e.get("src"), dst_ip=e["dst"], dst_port=e["dport"], protocol="tcp"))
        elif k == "file_create":
            doc.update(event_type="file_write", file=dict(path=e["path"], action="create"), process=dict(name=e["image"].rsplit("\\", 1)[-1]))
        else:
            continue
        lines.append(json.dumps(doc))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ Syslog
_PRI = {"ssh_fail": 36, "ssh_ok": 38, "cron": 78, "sudo": 85, "svc": 30, "ufw": 4, "exec": 86}


def _linux_line(e: Event, rng: random.Random):
    """Return (app, message, user, src) for a Linux abstract event."""
    k, u = e["kind"], e["user"]
    pid = rng.randint(800, 32000)
    if k == "ssh_fail":
        return "sshd", pid, f"Failed password for invalid user {u} from {e['src']} port {e['port']} ssh2"
    if k == "ssh_ok":
        return "sshd", pid, f"Accepted {e['method']} for {u} from {e['src']} port {rng.randint(30000, 60000)} ssh2"
    if k == "cron":
        return "CRON", pid, f"({u}) CMD ({e['cmd']})"
    if k == "sudo":
        return "sudo", pid, f"{u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND={e['cmd']}"
    if k == "svc":
        return "systemd", 1, e["msg"]
    if k == "ufw":
        return "kernel", 0, (f"[UFW BLOCK] IN=eth0 OUT= SRC={e['src']} DST={e['dst']} LEN=60 PROTO={e['proto']} "
                             f"SPT={rng.randint(30000, 60000)} DPT={e['dport']}")
    return "audit", pid, f"EXECVE user={u} cmd={e['cmd']}"


def render_syslog3164(events: List[Event], rng: random.Random) -> str:
    months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    lines = []
    for e in sorted(events, key=lambda x: x["t"]):
        app, pid, msg = _linux_line(e, rng)
        t = e["t"]
        stamp = f"{months[t.month - 1]} {t.day:2d} {t:%H:%M:%S}"
        lines.append(f"<{_PRI.get(e['kind'], 14)}>{stamp} {e['host']} {app}[{pid}]: {msg}")
    return "\n".join(lines) + "\n"


def render_syslog5424(events: List[Event], rng: random.Random) -> str:
    lines = []
    for e in sorted(events, key=lambda x: x["t"]):
        app, pid, msg = _linux_line(e, rng)
        sd = "-"
        if e["kind"] in ("ssh_fail", "ssh_ok"):
            sd = f'[auth@32473 user="{e["user"]}" src="{e["src"]}"]'
        msgid = {"ssh_fail": "AUTHFAIL", "ssh_ok": "AUTHOK"}.get(e["kind"], "ID47")
        lines.append(f"<{_PRI.get(e['kind'], 14)}>1 {iso_z(e['t'], True)} {e['host']} {app} {pid} {msgid} {sd} {msg}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ Suricata
def render_suricata(events: List[Event], rng: random.Random) -> str:
    lines = []
    for e in sorted(events, key=lambda x: x["t"]):
        if "src" not in e:
            continue
        doc = {"timestamp": e["t"].strftime("%Y-%m-%dT%H:%M:%S.") + f"{rng.randint(0, 999999):06d}+0000",
               "flow_id": rng.randint(10**14, 10**15), "in_iface": "eth0", "event_type": e["kind"],
               "src_ip": e["src"], "src_port": e.get("sport", 0), "dest_ip": e["dst"], "dest_port": e.get("dport", 0),
               "proto": e.get("proto", "TCP")}
        if e["kind"] == "alert":
            doc["alert"] = dict(action="blocked" if e.get("blocked") else "allowed", gid=1, signature_id=2_000_000 + zlib.crc32(e["sig"].encode()) % 90000,
                                rev=2, signature=e["sig"], category=e["cat"], severity=e["sev"])
            if "http" in e:
                h = e["http"]
                doc["http"] = dict(hostname=h["host"], url=h["url"], http_user_agent=h["ua"], http_method=h["method"], status=h["status"])
        elif e["kind"] == "dns":
            doc["dns"] = dict(type="query", id=rng.randint(1, 65000), rrname=e["qname"], rrtype=e["qtype"])
        elif e["kind"] == "http":
            doc["http"] = dict(hostname=e["host"], url=e["url"], http_user_agent=e["ua"], http_method=e["method"], status=e["status"])
        elif e["kind"] == "tls":
            doc["tls"] = dict(sni=e["sni"], version="TLS 1.3")
        elif e["kind"] == "flow":
            doc["flow"] = dict(bytes_toserver=e["bytes_ts"], bytes_toclient=e["bytes_tc"], pkts_toserver=rng.randint(5, 900), pkts_toclient=rng.randint(5, 900))
        lines.append(json.dumps(doc))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ Firewall CSV
FW_COLUMNS = ["timestamp", "device", "action", "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "bytes_out", "bytes_in", "rule", "app", "threat"]


def render_firewall(events: List[Event], rng: random.Random) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(FW_COLUMNS)
    for e in sorted(events, key=lambda x: x["t"]):
        if "src" not in e:
            continue
        kind = e["kind"]
        app = {"dns": "dns", "http": "web-browsing", "tls": "ssl"}.get(kind, e.get("app", "unknown-tcp"))
        threat = e.get("threat", "")
        action = "deny" if e.get("blocked") or (kind == "alert" and e["threat"] in ("Port Scan Detected", "Nmap Scan Detected", "SSH Brute Force Attempt")) else "allow"
        bytes_out = e.get("bytes_out", e.get("bytes_ts", rng.randint(200, 20000)))
        rule = e.get("rule", "Deny-Threat-Block" if action == "deny" else "Allow-Outbound-Web" if kind in ("http", "tls", "dns") else "Allow-Default")
        writer.writerow([iso_z(e["t"]), "fw-edge-01", action, e.get("proto", "TCP"), e["src"], e.get("sport", ""), e["dst"], e.get("dport", ""),
                         bytes_out, e.get("bytes_tc", rng.randint(200, 90000)), rule, app, threat])
    return buffer.getvalue()


# ------------------------------------------------------------------ CEF
def _cef_escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|")


def _cef_line(t, sigid, name, severity, host, **ext) -> str:
    pairs = " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v not in (None, ""))
    return f"CEF:0|SyntheticSec|Sentinel-Gateway|4.2|{sigid}|{name}|{severity}|rt={int(t.timestamp() * 1000)} dvchost={host} {pairs}"


def render_cef(events: List[Event], rng: random.Random) -> str:
    lines = []
    for e in sorted(events, key=lambda x: x["t"]):
        k, t, h, u = e["kind"], e["t"], e["host"] or "sensor-01", e["user"]
        if k == "alert":
            sev = {1: 9, 2: 6}.get(e["sev"], 3)
            lines.append(_cef_line(t, 3000 + zlib.crc32(e["sig"].encode()) % 900, e["sig"], sev, "ids-gw-01", src=e["src"], dst=e["dst"], spt=e.get("sport"),
                                   dpt=e.get("dport"), proto=e.get("proto", "TCP"), act="alert", msg=e["threat"]))
        elif k in ("dns", "http", "tls", "flow"):
            names = {"dns": "DNS Query", "http": "HTTP Request", "tls": "TLS Session", "flow": "Network Flow"}
            msg = {"dns": e.get("qname"), "http": f"{e.get('method')} {e.get('host')}{e.get('url')}", "tls": e.get("sni"), "flow": e.get("app")}[k]
            lines.append(_cef_line(t, 1000, names[k], 1, "ids-gw-01", src=e["src"], dst=e["dst"], spt=e.get("sport"), dpt=e.get("dport"), proto=e.get("proto", "TCP"), act="allow", msg=msg))
        elif k == "proc":
            lines.append(_cef_line(t, 5001, "Process Creation", 3, h, suser=u, sproc=e["image"].rsplit("\\", 1)[-1], cs1Label="CommandLine", cs1=e["cmd"], msg=f"parent {e.get('parent', '')}"))
        elif k in ("logon_fail", "logon_ok"):
            name = "Failed Logon" if k == "logon_fail" else "Successful Logon"
            lines.append(_cef_line(t, 5002, name, 4 if k == "logon_fail" else 2, h, suser=u, src=e.get("src") if e.get("src") != "-" else None, act="failure" if k == "logon_fail" else "success",
                                   msg=f"An account failed to log on logon type {e.get('ltype', 3)}" if k == "logon_fail" else f"An account was successfully logged on type {e.get('ltype', 3)}"))
        elif k == "share":
            lines.append(_cef_line(t, 5003, "Network Share Access", 5, h, suser=u, src=e.get("src"), msg=f"ShareName={e['share']}"))
        elif k == "svc_install":
            lines.append(_cef_line(t, 5004, "Service Installed", 4, h, msg=f"A service was installed in the system. ServiceName={e['name']} ImagePath={e['path']}"))
        elif k == "log_clear":
            lines.append(_cef_line(t, 5005, "Audit Log Cleared", 8, h, suser=u, msg="The audit log was cleared"))
        elif k == "lsass_access":
            lines.append(_cef_line(t, 5006, "Process Access", 8, h, suser=u, msg=f"SourceImage={e['image']} TargetImage=C:\\Windows\\System32\\lsass.exe GrantedAccess=0x1410"))
        elif k == "file_create":
            lines.append(_cef_line(t, 5007, "File Created", 3, h, suser=u, msg=f"TargetFilename={e['path']}"))
        elif k == "reg_set":
            lines.append(_cef_line(t, 5008, "Registry Value Set", 3, h, suser=u, msg=f"TargetObject={e['key']} Details={e['value']}"))
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ dataset definitions
def host_events(name: str, benign_n: int, hours: float, stories: List[Callable], typos: int = 2, noise_fails: int = 0) -> List[Event]:
    rng = rng_for(name)
    events = st.windows_benign(rng, BASE, hours, benign_n, typos)
    for index, story in enumerate(stories):
        events += story(rng, BASE + st.timedelta(hours=min(2 + index * 3, hours * 0.4)))
    for t in st.scatter(rng, BASE, hours, noise_fails):
        events.append(st.ev(t, "logon_fail", rng.choice(st.WORKSTATIONS), rng.choice(st.USERS + ["admin"]), src=f"198.51.100.{rng.randint(100, 250)}", ltype=3))
    return events


def linux_events(name: str, benign_n: int, hours: float, stories: List[Callable]) -> List[Event]:
    rng = rng_for(name)
    events = st.linux_benign(rng, BASE, hours, benign_n)
    for index, story in enumerate(stories):
        events += story(rng, BASE + st.timedelta(hours=min(2 + index * 3, hours * 0.4)))
    return events


def net_events(name: str, benign_n: int, hours: float, stories: List[Callable]) -> List[Event]:
    rng = rng_for(name)
    events = st.network_benign(rng, BASE, hours, benign_n)
    for index, story in enumerate(stories):
        events += story(rng, BASE + st.timedelta(hours=min(2 + index * 3, hours * 0.4)))
    return events


HOST_SETS = [
    ("01_bruteforce_psexec_exfil", 140, 8, [st.windows_intrusion], 2, 0),
    ("02_benign_baseline", 320, 10, [], 3, 0),
    ("03_ransomware_mixed", 180, 8, [st.windows_ransomware], 2, 0),
    ("04_iis_webshell_noisy", 200, 8, [st.windows_web_compromise], 2, 30),
    ("05_longdwell_apt", 260, 72, [st.windows_longdwell], 2, 0),
]
LINUX_SETS = [
    ("01_ssh_bruteforce_exfil", 150, 8, [st.linux_intrusion]),
    ("02_benign_baseline", 300, 10, []),
    ("03_cryptojacking_mixed", 160, 8, [st.linux_cryptojack]),
    ("04_recon_noise_only", 140, 8, [st.linux_recon]),
    ("05_insider_dbserver", 180, 72, [st.linux_insider]),
]
NET_SETS = [
    ("01_web_to_exfil", 220, 8, [st.network_intrusion]),
    ("02_benign_baseline", 320, 10, []),
    ("03_ransomware_mixed", 180, 8, [st.network_ransomware]),
    ("04_recon_noise_only", 200, 8, [st.network_recon]),
    ("05_longdwell", 200, 72, [st.network_longdwell]),
]


def write(folder: str, filename: str, text: str) -> None:
    directory = OUT / folder
    directory.mkdir(parents=True, exist_ok=True)
    (directory / filename).write_text(text, encoding="utf-8")


def main() -> None:
    for old in OUT.rglob("*"):
        if old.is_file():
            old.unlink()
    total = 0
    for tag, n, hours, stories, typos, noise in HOST_SETS:
        events = host_events("win" + tag, n, hours, stories, typos, noise)
        write("windows", f"windows_{tag}.xml", render_windows(events))
        edr_events = host_events("edr" + tag, n, hours, stories, typos, noise)
        write("edr", f"edr_{tag}.json", render_edr(edr_events, rng_for("edrr" + tag)))
        total += len(events) + len(edr_events)
    for tag, n, hours, stories in LINUX_SETS:
        events = linux_events("sys" + tag, n, hours, stories)
        write("syslog_rfc3164", f"syslog3164_{tag}.log", render_syslog3164(events, rng_for("r3164" + tag)))
        events5424 = linux_events("s5424" + tag, n, hours, stories)
        write("syslog_rfc5424", f"syslog5424_{tag}.log", render_syslog5424(events5424, rng_for("r5424" + tag)))
        total += len(events) + len(events5424)
    for tag, n, hours, stories in NET_SETS:
        for folder, prefix, ext, renderer in (("suricata", "suricata", "json", render_suricata), ("firewall", "firewall", "csv", render_firewall), ("cef", "cef", "log", render_cef)):
            events = net_events(prefix + tag, n, hours, stories)
            write(folder, f"{prefix}_{tag}.{ext}", renderer(events, rng_for("r" + prefix + tag)))
            total += len(events)
    # CEF also carries endpoint telemetry: overwrite two datasets with host-event CEF files.
    for tag, n, hours, stories, typos, noise in HOST_SETS[:3:2]:
        events = host_events("cefhost" + tag, n, hours, stories, typos, noise)
        write("cef", f"cef_endpoint_{tag}.log", render_cef(events, rng_for("rcefh" + tag)))
        total += len(events)
    print(f"Generated {sum(1 for _ in OUT.rglob('*') if _.is_file())} files, ~{total} synthetic events in {OUT}")


if __name__ == "__main__":
    main()
