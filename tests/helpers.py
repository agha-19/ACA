import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.pipeline import AnalysisPipeline  # noqa: E402

SAMPLES = ROOT / "data" / "sample_logs"
FORMAT_SAMPLES = {
    "Windows Event XML": SAMPLES / "windows" / "windows_01_bruteforce_psexec_exfil.xml",
    "Syslog RFC 3164": SAMPLES / "syslog_rfc3164" / "syslog3164_01_ssh_bruteforce_exfil.log",
    "Syslog RFC 5424": SAMPLES / "syslog_rfc5424" / "syslog5424_01_ssh_bruteforce_exfil.log",
    "Suricata JSON": SAMPLES / "suricata" / "suricata_01_web_to_exfil.json",
    "CEF": SAMPLES / "cef" / "cef_01_web_to_exfil.log",
    "Firewall CSV": SAMPLES / "firewall" / "firewall_01_web_to_exfil.csv",
    "EDR JSON": SAMPLES / "edr" / "edr_01_bruteforce_psexec_exfil.json",
}
_PIPELINE = None


def get_pipeline() -> AnalysisPipeline:
    global _PIPELINE
    if _PIPELINE is None:
        _PIPELINE = AnalysisPipeline()
        _PIPELINE.ensure_trained(validate=True)
    return _PIPELINE


def sample_bytes(fmt: str) -> bytes:
    return FORMAT_SAMPLES[fmt].read_bytes()
