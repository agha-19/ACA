"""Same log format, different layout: every variant must yield the same number of events (any log is accepted)."""
import csv
import io
import json
import re
import unittest
from xml.dom import minidom

from tests.helpers import SAMPLES
from core.log_ingestor import LogIngestionModule

MODULE = LogIngestionModule()
S = SAMPLES


def rd(path):
    return (S / path).read_text(encoding="utf-8")


def build_cases():
    
    cases = {}
    win = rd("windows/windows_01_bruteforce_psexec_exfil.xml"); wn = len(re.findall(r"<Event\b", win))
    def pretty_xml(t): return "\n".join(minidom.parseString(b).toprettyxml(indent="  ").split("\n", 1)[1] for b in re.findall(r"<Event\b.*?</Event>", t, re.S))
    cases["win: pretty multi-line blocks"] = (pretty_xml(win), wn)
    cases["win: <Events> root + xml decl + CRLF"] = ('<?xml version="1.0" encoding="utf-8"?>\r\n<Events>\r\n' + win.replace("\n", "\r\n") + "</Events>\r\n", wn)
    cases["win: no namespace"] = (win.replace(' xmlns="http://schemas.microsoft.com/win/2004/08/events/event"', ""), wn)
    cases["win: UTF-16 (PowerShell export)"] = (win.encode("utf-16"), wn)
    cases["win: UTF-8 BOM"] = (b"\xef\xbb\xbf" + win.encode(), wn)
    su = rd("suricata/suricata_01_web_to_exfil.json"); docs = [json.loads(l) for l in su.splitlines()]
    cases["suricata: pretty multi-line objects"] = ("\n".join(json.dumps(d, indent=2) for d in docs), len(docs))
    cases["suricata: one JSON array"] = (json.dumps(docs), len(docs))
    cases["suricata: CRLF"] = (su.replace("\n", "\r\n"), len(docs))
    ed = rd("edr/edr_01_bruteforce_psexec_exfil.json"); edocs = [json.loads(l) for l in ed.splitlines()]
    cases["edr: pretty multi-line objects"] = ("\n".join(json.dumps(d, indent=2) for d in edocs), len(edocs))
    cases["edr: JSON array"] = (json.dumps(edocs, indent=1), len(edocs))
    s3 = rd("syslog_rfc3164/syslog3164_01_ssh_bruteforce_exfil.log"); n3 = len(s3.splitlines())
    cases["3164: CRLF"] = (s3.replace("\n", "\r\n"), n3)
    cases["3164: no <PRI>"] = (re.sub(r"^<\d+>", "", s3, flags=re.M), n3)
    s5 = rd("syslog_rfc5424/syslog5424_01_ssh_bruteforce_exfil.log"); n5 = len(s5.splitlines())
    cases["5424: CRLF"] = (s5.replace("\n", "\r\n"), n5)
    cases["5424: leading blank lines"] = ("\n\n" + s5, n5)
    ce = rd("cef/cef_01_web_to_exfil.log"); nc = len(ce.splitlines())
    cases["cef: syslog prefix on each line"] = ("\n".join("<134>Aug  3 06:00:00 gw01 " + l for l in ce.splitlines()), nc)
    cases["cef: CRLF"] = (ce.replace("\n", "\r\n"), nc)
    fw = rd("firewall/firewall_01_web_to_exfil.csv"); rows = list(csv.reader(io.StringIO(fw))); nf = len(rows) - 1
    re_order = [rows[0][::-1]] + [r[::-1] for r in rows[1:]]
    b = io.StringIO(); csv.writer(b, quoting=csv.QUOTE_ALL).writerows(re_order)
    cases["firewall: reversed columns + all quoted"] = (b.getvalue(), nf)
    cases["firewall: semicolon delimiter"] = (fw.replace(",", ";"), nf)
    cases["firewall: CRLF + BOM"] = ("\ufeff" + fw.replace("\n", "\r\n"), nf)
    cases["generic: unknown app log"] = ("2026-08-03 06:00:01 INFO app started\n2026-08-03 06:00:09 WARN cmd=powershell -enc AAAA from 10.0.0.9\n", 2)

    return cases


class LogVariantTests(unittest.TestCase):
    def test_variants_of_each_format_are_all_accepted(self):
        for name, (blob, expected) in build_cases().items():
            with self.subTest(variant=name):
                data = blob if isinstance(blob, bytes) else blob.encode()
                result = MODULE.ingest("variant.txt", data)
                self.assertEqual(result.stats.total_events, expected)


if __name__ == "__main__":
    unittest.main()
