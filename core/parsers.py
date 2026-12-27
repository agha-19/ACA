from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from core.errors import UnsupportedFormatError
from core.timeutils import parse_epoch, parse_iso_timestamp, parse_syslog_3164_timestamp

FORMAT_WINDOWS = "Windows Event XML"
FORMAT_SYSLOG_3164 = "Syslog RFC 3164"
FORMAT_SYSLOG_5424 = "Syslog RFC 5424"
FORMAT_SURICATA = "Suricata JSON"
FORMAT_CEF = "CEF"
FORMAT_FIREWALL = "Firewall CSV"
FORMAT_EDR = "EDR JSON"
SUPPORTED_FORMATS = (FORMAT_WINDOWS, FORMAT_SYSLOG_3164, FORMAT_SYSLOG_5424,
                     FORMAT_SURICATA, FORMAT_CEF, FORMAT_FIREWALL, FORMAT_EDR)

MAX_MESSAGE_CHARS = 1500
LARGE_TRANSFER_BYTES = 50_000_000
DETECTION_SAMPLE_CHARS = 4096
FIREWALL_REQUIRED_COLUMNS = {"timestamp", "action", "src_ip", "dst_ip"}


@dataclass
class ParsedRecord:
    fields: Dict[str, Any]
    raw: str


@dataclass
class ParseOutcome:
    records: List[ParsedRecord] = field(default_factory=list)
    skipped: int = 0


# --------------------------------------------------------------------------- detection
def detect_format(text: str) -> str:
    """Inspect the beginning of the file and return one of SUPPORTED_FORMATS."""
    sample = text[:DETECTION_SAMPLE_CHARS].lstrip("\ufeff \t\r\n")
    if not sample:
        raise UnsupportedFormatError("The file is empty.")
    first_line = sample.splitlines()[0]
    if re.search(r"<Event[\s>]", sample) and ("<System" in sample or "<EventData" in sample):
        return FORMAT_WINDOWS
    if re.search(r"CEF:\d+\|", first_line):
        return FORMAT_CEF
    if re.match(r"<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T", first_line):
        return FORMAT_SYSLOG_5424
    if re.match(r"(<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s+\S+\s+\S+", first_line):
        return FORMAT_SYSLOG_3164
    if first_line[:1] in "{[":
        detected = _detect_json_flavour(sample)
        if detected:
            return detected
    header = _csv_header(first_line)
    if FIREWALL_REQUIRED_COLUMNS <= header:
        return FORMAT_FIREWALL
    # Not one of the 7 supported formats: still accepted, as a generic text log (see core/generic_parser.py).
    return "Generic text log"


def _detect_json_flavour(sample: str) -> Optional[str]:
    if '"sensor_id"' in sample:
        return FORMAT_EDR
    if any(key in sample for key in ('"dest_ip"', '"flow_id"', '"in_iface"')):
        return FORMAT_SURICATA
    return None


# --------------------------------------------------------------------------- shared helpers
def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "-", "None", "null") else text


def _csv_delimiter(header_line: str) -> str:
    """Comma, semicolon, tab or pipe: whichever splits the header line into the most columns."""
    return max(",;\t|", key=lambda delimiter: header_line.count(delimiter))


def _csv_header(header_line: str) -> set:
    """Lower-cased column names of a CSV header line (quotes and BOM removed)."""
    row = next(csv.reader([header_line.lstrip("\ufeff")], delimiter=_csv_delimiter(header_line)), [])
    return {column.strip().lower() for column in row}


def _to_port(value: Any) -> Optional[int]:
    try:
        port = int(str(value))
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _syslog_severity_label(priority: Optional[int]) -> str:
    if priority is None:
        return "Low"
    level = priority % 8
    if level <= 2:
        return "Critical"
    return {3: "High", 4: "Medium"}.get(level, "Low")


def _cef_severity_label(raw: str) -> str:
    try:
        number = int(raw)
    except ValueError:
        return {"low": "Low", "medium": "Medium", "high": "High", "very-high": "Critical"}.get(raw.lower(), "Low")
    return "Low" if number <= 3 else "Medium" if number <= 6 else "High" if number <= 8 else "Critical"


_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_SSH_FROM = re.compile(r"for (?:invalid user )?(?P<user>\S+) from " + _IP + r"(?: port (?P<port>\d+))?")
_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:.*?USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
_KERNEL_FLOW = re.compile(r"SRC=" + _IP + r".*?DST=" + _IP + r".*?PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+))?(?:.*?DPT=(?P<dpt>\d+))?")
_USER_KV = re.compile(r"\b(?:user|USER|acct|uid_name)=(?P<user>[\w.$-]+)")
_SESSION_USER = re.compile(r"session (?:opened|closed) for user (?P<user>[\w.$-]+)")
_CRON_CMD = re.compile(r"\((?P<user>[\w.$-]+)\)\s+CMD\s+\((?P<cmd>.*)\)\s*$")
_ANY_IP = re.compile(_IP)


def extract_syslog_entities(message: str) -> Dict[str, Any]:
    """Pull user / IP / port / command out of a free-text syslog message."""
    entities: Dict[str, Any] = {}
    if (match := _SSH_FROM.search(message)):
        entities.update(username=match.group("user"), source_ip=match.group(2), source_port=_to_port(match.group("port")))
    if (match := _SUDO.match(message)):
        entities.update(username=match.group("user"), command_line=match.group("cmd").strip())
    if (match := _CRON_CMD.search(message)):
        entities.update(username=match.group("user"), command_line=match.group("cmd").strip())
    if (match := _KERNEL_FLOW.search(message)):
        entities.update(source_ip=match.group(1), destination_ip=match.group(2), protocol=match.group("proto"),
                        source_port=_to_port(match.group("spt")), destination_port=_to_port(match.group("dpt")))
    if "username" not in entities:
        if (match := _SESSION_USER.search(message)) or (match := _USER_KV.search(message)):
            entities["username"] = match.group("user")
    if "source_ip" not in entities and (match := _ANY_IP.search(message)):
        entities["source_ip"] = match.group(1)
    return entities


# --------------------------------------------------------------------------- Windows Event XML
_WINDOWS_TEMPLATES = {
    "4624": "An account was successfully logged on.", "4625": "An account failed to log on.",
    "4648": "A logon was attempted using explicit credentials.", "4672": "Special privileges assigned to new logon.",
    "4688": "A new process has been created.", "4698": "A scheduled task was created.",
    "4720": "A user account was created.", "4728": "A member was added to a security-enabled global group.",
    "4732": "A member was added to a security-enabled local group.", "4769": "A Kerberos service ticket was requested.",
    "4776": "The computer attempted to validate the credentials for an account.",
    "4662": "An operation was performed on an object.", "5140": "A network share object was accessed.",
    "7045": "A service was installed in the system.", "1102": "The audit log was cleared.",
    "4104": "Creating Scriptblock text.", "4103": "Executing Pipeline.",
}
_SYSMON_TEMPLATES = {
    "1": "Process Create.", "3": "Network connection detected.", "8": "CreateRemoteThread detected.",
    "10": "Process accessed.", "11": "File created.", "13": "Registry value set.",
}
_WINDOWS_ACTIONS = {"4624": "logon_success", "4625": "logon_failure", "4688": "process_create",
                    "7045": "service_install", "1102": "log_cleared", "5140": "share_access"}
_EVENTDATA_ORDER = ("TargetUserName", "SubjectUserName", "User")
_EVENTDATA_SKIP = {"SubjectUserSid", "TargetUserSid", "SubjectLogonId", "TargetLogonId", "ProcessGuid", "LogonGuid"}
_EVENT_BLOCK = re.compile(r"<Event\b.*?</Event>", re.DOTALL)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_windows_xml(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    for block in _EVENT_BLOCK.findall(text):
        if "<!DOCTYPE" in block or "<!ENTITY" in block:
            outcome.skipped += 1
            continue
        try:
            root = ET.fromstring(block)
        except ET.ParseError:
            outcome.skipped += 1
            continue
        record = _windows_record(root, block)
        if record is None:
            outcome.skipped += 1
        else:
            outcome.records.append(record)
    return outcome


def _windows_record(root: ET.Element, raw: str) -> Optional[ParsedRecord]:
    system: Dict[str, str] = {}
    provider = ""
    system_time = None
    for element in root.iter():
        name = _local_name(element.tag)
        if name == "Provider":
            provider = element.attrib.get("Name", "")
        elif name == "TimeCreated":
            system_time = element.attrib.get("SystemTime")
        elif name in ("EventID", "Computer", "Channel"):
            system[name] = (element.text or "").strip()
    if not system.get("EventID"):
        return None
    data: Dict[str, str] = {}
    for element in root.iter():
        if _local_name(element.tag) == "Data":
            key = element.attrib.get("Name")
            if key and key not in _EVENTDATA_SKIP and (element.text or "").strip():
                data[key] = element.text.strip()
    event_id = system["EventID"]
    is_sysmon = "sysmon" in provider.lower()
    template = (_SYSMON_TEMPLATES if is_sysmon else _WINDOWS_TEMPLATES).get(event_id, f"Windows event {event_id}.")
    details = " ".join(f"{key}={value}" for key, value in data.items())
    username = next((_clean(data.get(key)) for key in _EVENTDATA_ORDER if _clean(data.get(key))), None)
    if username and "\\" in username:
        username = username.rsplit("\\", 1)[-1]
    if username and "@" in username:
        username = username.split("@", 1)[0]
    computer = _clean(system.get("Computer"))
    if computer and not computer.replace(".", "").isdigit():
        computer = computer.split(".", 1)[0]
    fields = {
        "timestamp": parse_iso_timestamp(system_time), "hostname": computer,
        "username": username, "event_id": event_id,
        "source_ip": _clean(data.get("IpAddress") or data.get("SourceIp")),
        "destination_ip": _clean(data.get("DestinationIp")),
        "source_port": _to_port(data.get("IpPort") or data.get("SourcePort")),
        "destination_port": _to_port(data.get("DestinationPort")),
        "process_name": _clean(data.get("NewProcessName") or data.get("Image")),
        "command_line": _clean(data.get("CommandLine") or data.get("ScriptBlockText")),
        "action": _WINDOWS_ACTIONS.get(event_id, "event"),
        "message": f"{template} {details}"[:MAX_MESSAGE_CHARS],
        "vendor": "Microsoft", "product": provider or "Windows",
    }
    return ParsedRecord(fields, raw)


# --------------------------------------------------------------------------- Syslog
_SYSLOG_3164 = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<tag>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
_SYSLOG_5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?P<sd>-|(?:\[.*?(?<!\\)\])+)\s*(?P<msg>.*)$")
_SD_PARAM = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def parse_syslog_3164(text: str, default_year: int = 2026) -> ParseOutcome:
    outcome = ParseOutcome()
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _SYSLOG_3164.match(line)
        if not match:
            outcome.skipped += 1
            continue
        priority = int(match.group("pri")) if match.group("pri") else None
        message = match.group("msg")
        fields = {
            "timestamp": parse_syslog_3164_timestamp(match.group("ts"), default_year),
            "hostname": match.group("host"), "process_name": match.group("tag"),
            "message": message[:MAX_MESSAGE_CHARS], "severity": _syslog_severity_label(priority),
            "vendor": "Syslog", "product": match.group("tag"), "protocol": None,
        }
        fields.update(extract_syslog_entities(message))
        outcome.records.append(ParsedRecord(fields, line))
    return outcome


def parse_syslog_5424(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _SYSLOG_5424.match(line)
        if not match:
            outcome.skipped += 1
            continue
        message = match.group("msg")
        structured = {key: value for key, value in _SD_PARAM.findall(match.group("sd"))}
        fields = {
            "timestamp": parse_iso_timestamp(match.group("ts")), "hostname": _clean(match.group("host")),
            "process_name": _clean(match.group("app")), "event_id": _clean(match.group("msgid")),
            "message": message[:MAX_MESSAGE_CHARS], "severity": _syslog_severity_label(int(match.group("pri"))),
            "vendor": "Syslog", "product": _clean(match.group("app")),
        }
        fields.update(extract_syslog_entities(message))
        for sd_key, field_name in (("user", "username"), ("src", "source_ip"), ("dst", "destination_ip")):
            if sd_key in structured:
                fields[field_name] = structured[sd_key]
        for sd_key, field_name in (("spt", "source_port"), ("dpt", "destination_port")):
            if sd_key in structured:
                fields[field_name] = _to_port(structured[sd_key])
        outcome.records.append(ParsedRecord(fields, line))
    return outcome


# --------------------------------------------------------------------------- Suricata
def _iter_json_documents(text: str):
    """Yield (document, raw_text, ok): a JSON array, JSON Lines, or a stream of multi-line (pretty-printed) objects."""
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            for item in json.loads(stripped):
                yield item, json.dumps(item), True
        except json.JSONDecodeError:
            yield None, stripped[:200], False
        return
    results = []
    for line in text.splitlines():
        if line.strip():
            try:
                results.append((json.loads(line), line, True))
            except json.JSONDecodeError:
                results.append((None, line, False))
    if any(ok for _, _, ok in results):
        yield from results
        return
    decoder, position = json.JSONDecoder(), 0
    while position < len(stripped):
        try:
            document, end = decoder.raw_decode(stripped, position)
        except json.JSONDecodeError:
            yield None, stripped[position:position + 200], False
            return
        yield document, stripped[position:end], True
        position = end
        while position < len(stripped) and stripped[position] in " \t\r\n,":
            position += 1


def parse_suricata_json(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    for document, raw, ok in _iter_json_documents(text):
        if not ok or not isinstance(document, dict):
            outcome.skipped += 1
            continue
        outcome.records.append(ParsedRecord(_suricata_fields(document), raw))
    return outcome


def _suricata_fields(doc: Dict[str, Any]) -> Dict[str, Any]:
    event_type = str(doc.get("event_type", "event"))
    alert = doc.get("alert") or {}
    http = doc.get("http") or {}
    dns = doc.get("dns") or {}
    flow = doc.get("flow") or {}
    event_id = None
    severity = "Low"
    if event_type == "alert":
        message = f"{alert.get('signature', 'alert')} [category: {alert.get('category', 'n/a')}] [sid {alert.get('signature_id', 'n/a')}]"
        event_id = _clean(alert.get("signature_id"))
        severity = {1: "High", 2: "Medium"}.get(alert.get("severity"), "Low")
    elif event_type == "dns":
        message = f"DNS {dns.get('type', 'query')} {dns.get('rrname', '')} {dns.get('rrtype', '')}".strip()
    elif event_type == "http":
        message = (f"HTTP {http.get('http_method', '')} {http.get('hostname', '')}{http.get('url', '')} "
                   f"UA={http.get('http_user_agent', '')} status={http.get('status', '')}")
    elif event_type == "tls":
        message = f"TLS sni={(doc.get('tls') or {}).get('sni', '')}"
    elif event_type == "flow":
        message = (f"flow {doc.get('proto', '')} bytes_toserver={flow.get('bytes_toserver', 0)} "
                   f"bytes_toclient={flow.get('bytes_toclient', 0)}")
    else:
        message = f"Suricata {event_type} event"
    return {
        "timestamp": parse_iso_timestamp(_clean(doc.get("timestamp"))), "source_ip": _clean(doc.get("src_ip")),
        "destination_ip": _clean(doc.get("dest_ip")), "source_port": _to_port(doc.get("src_port")),
        "destination_port": _to_port(doc.get("dest_port")), "protocol": _clean(doc.get("proto")),
        "event_id": event_id, "action": _clean(alert.get("action")) or event_type,
        "message": message[:MAX_MESSAGE_CHARS], "severity": severity, "vendor": "OISF",
        "product": "Suricata", "hostname": _clean(doc.get("host")),
    }


# --------------------------------------------------------------------------- CEF
_CEF_PIPE = re.compile(r"(?<!\\)\|")
_CEF_EXTENSION = re.compile(r"(\w+)=(.*?)(?=\s+\w+=|$)")


def _cef_unescape(value: str) -> str:
    return value.replace("\\=", "=").replace("\\|", "|").replace("\\\\", "\\")


def parse_cef(text: str, default_year: int = 2026) -> ParseOutcome:
    outcome = ParseOutcome()
    for line in text.splitlines():
        if not line.strip():
            continue
        start = line.find("CEF:")
        if start < 0:
            outcome.skipped += 1
            continue
        parts = _CEF_PIPE.split(line[start:], maxsplit=7)
        if len(parts) < 7:
            outcome.skipped += 1
            continue
        extension = {key: _cef_unescape(value) for key, value in _CEF_EXTENSION.findall(parts[7] if len(parts) > 7 else "")}
        outcome.records.append(ParsedRecord(_cef_fields(line[:start], parts, extension, default_year), line))
    return outcome


def _cef_fields(prefix: str, parts: List[str], ext: Dict[str, str], default_year: int) -> Dict[str, Any]:
    labelled = {ext[f"cs{i}Label"]: ext[f"cs{i}"] for i in range(1, 7) if f"cs{i}Label" in ext and f"cs{i}" in ext}
    signature_id, name, severity = _cef_unescape(parts[4]), _cef_unescape(parts[5]), parts[6]
    timestamp = parse_epoch(ext.get("rt")) if ext.get("rt") else None
    header_host = None
    header = re.match(r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)", prefix.strip())
    if header:
        header_host = header.group("host")
        timestamp = timestamp or parse_syslog_3164_timestamp(header.group("ts"), default_year)
    command_line = labelled.get("CommandLine") or ext.get("cmd")
    detail = " ".join(part for part in (ext.get("msg"), f"cmd={command_line}" if command_line else "") if part)
    return {
        "timestamp": timestamp, "source_ip": _clean(ext.get("src")), "destination_ip": _clean(ext.get("dst")),
        "source_port": _to_port(ext.get("spt")), "destination_port": _to_port(ext.get("dpt")),
        "protocol": _clean(ext.get("proto")), "username": _clean(ext.get("suser") or ext.get("duser")),
        "hostname": _clean(ext.get("dhost") or ext.get("dvchost") or ext.get("shost") or header_host),
        "process_name": _clean(ext.get("sproc") or ext.get("dproc")), "command_line": _clean(command_line),
        "action": _clean(ext.get("act")), "event_id": _clean(signature_id),
        "message": f"{name}. {detail}".strip()[:MAX_MESSAGE_CHARS], "severity": _cef_severity_label(severity),
        "vendor": _cef_unescape(parts[1]), "product": _cef_unescape(parts[2]),
    }


# --------------------------------------------------------------------------- Firewall CSV
def parse_firewall_csv(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    text = text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text), delimiter=_csv_delimiter(text.splitlines()[0] if text.strip() else ","))
    if not reader.fieldnames or not FIREWALL_REQUIRED_COLUMNS <= {name.strip().lower() for name in reader.fieldnames}:
        outcome.skipped += 1
        return outcome
    for row in reader:
        row = {(key or "").strip().lower(): (value or "").strip() for key, value in row.items()}
        if not row.get("timestamp") or not row.get("src_ip"):
            outcome.skipped += 1
            continue
        outcome.records.append(ParsedRecord(_firewall_fields(row), ",".join(row.values())))
    return outcome


def _is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _firewall_fields(row: Dict[str, str]) -> Dict[str, Any]:
    bytes_out = int(row["bytes_out"]) if row.get("bytes_out", "").isdigit() else 0
    parts = [f"{row.get('action', '')} {row.get('protocol', '')} {row['src_ip']}:{row.get('src_port', '')} -> "
             f"{row.get('dst_ip', '')}:{row.get('dst_port', '')}",
             f"app={row.get('app', '')}", f"rule={row.get('rule', '')}", f"bytes_out={bytes_out}"]
    if row.get("threat"):
        parts.append(f"threat={row['threat']}")
    if bytes_out >= LARGE_TRANSFER_BYTES and _is_public(row.get("dst_ip", "")):
        parts.append("large outbound transfer")
    return {
        "timestamp": parse_iso_timestamp(row["timestamp"]), "hostname": _clean(row.get("device")),
        "action": _clean(row.get("action")), "protocol": _clean(row.get("protocol")),
        "source_ip": _clean(row["src_ip"]), "source_port": _to_port(row.get("src_port")),
        "destination_ip": _clean(row.get("dst_ip")), "destination_port": _to_port(row.get("dst_port")),
        "username": _clean(row.get("user")), "message": " ".join(parts)[:MAX_MESSAGE_CHARS],
        "severity": "Low", "vendor": "SyntheticNGFW", "product": "Firewall",
    }


# --------------------------------------------------------------------------- EDR JSON
def parse_edr_json(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    for document, raw, ok in _iter_json_documents(text):
        if not ok or not isinstance(document, dict):
            outcome.skipped += 1
            continue
        outcome.records.append(ParsedRecord(_edr_fields(document), raw))
    return outcome


def _edr_fields(doc: Dict[str, Any]) -> Dict[str, Any]:
    process = doc.get("process") or {}
    network = doc.get("network") or {}
    file_info = doc.get("file") or {}
    registry = doc.get("registry") or {}
    detection = doc.get("detection") or {}
    event_type = str(doc.get("event_type", "event"))
    pieces = [f"EDR {event_type}:"]
    if process:
        pieces.append(f"process={process.get('name', '')} parent={process.get('parent_name', '')} "
                      f"cmd={process.get('command_line', '')}")
    if network:
        pieces.append(f"connection {network.get('src_ip', '')} -> {network.get('dst_ip', '')}:{network.get('dst_port', '')}")
    if file_info:
        pieces.append(f"file {file_info.get('action', 'write')} {file_info.get('path', '')}")
    if registry:
        pieces.append(f"registry {registry.get('key', '')} {registry.get('value', '')}")
    if detection:
        pieces.append(f"detection={detection.get('name', '')} {detection.get('description', '')}")
    severity = str(detection.get("severity", "low")).capitalize()
    return {
        "timestamp": parse_iso_timestamp(_clean(doc.get("ts") or doc.get("timestamp"))),
        "hostname": _clean(doc.get("hostname")), "username": _clean(doc.get("username")),
        "source_ip": _clean(network.get("src_ip")), "destination_ip": _clean(network.get("dst_ip")),
        "source_port": _to_port(network.get("src_port")), "destination_port": _to_port(network.get("dst_port")),
        "protocol": _clean(network.get("protocol")), "process_name": _clean(process.get("name")),
        "command_line": _clean(process.get("command_line")), "action": event_type,
        "event_id": _clean(doc.get("event_id")), "message": " ".join(pieces)[:MAX_MESSAGE_CHARS],
        "severity": severity if severity in ("Low", "Medium", "High", "Critical") else "Low",
        "vendor": "SyntheticEDR", "product": _clean(doc.get("sensor_id")) or "EDR",
    }


PARSERS: Dict[str, Callable[..., ParseOutcome]] = {
    FORMAT_WINDOWS: parse_windows_xml, FORMAT_SYSLOG_3164: parse_syslog_3164,
    FORMAT_SYSLOG_5424: parse_syslog_5424, FORMAT_SURICATA: parse_suricata_json,
    FORMAT_CEF: parse_cef, FORMAT_FIREWALL: parse_firewall_csv, FORMAT_EDR: parse_edr_json,
}
