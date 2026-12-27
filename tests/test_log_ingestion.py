import json
import unittest
from tests.helpers import FORMAT_SAMPLES, SAMPLES, get_pipeline, sample_bytes
from core.errors import FileValidationError, ParseError, UnsupportedFormatError
from core.log_ingestor import LogIngestionModule, sanitize_filename
from core import parsers

MODULE = LogIngestionModule()


class FormatAndParserTests(unittest.TestCase):
    def test_detect_and_parse_all_seven_formats(self):
        for expected, path in FORMAT_SAMPLES.items():
            with self.subTest(fmt=expected):
                result = MODULE.ingest(path.name, path.read_bytes())
                self.assertEqual(result.stats.detected_format, expected)
                self.assertGreater(result.stats.total_events, 100)
                self.assertEqual(result.stats.skipped_records, 0)
                self.assertGreater(result.stats.matched_events, 10)
                self.assertEqual(result.stats.total_events, result.stats.matched_events + result.stats.unmatched_events)
                self.assertTrue(all(e.timestamp is not None for e in result.events))
                self.assertTrue(all(e.source_format == expected for e in result.events))

    def test_every_sample_file_parses(self):
        files = [p for p in SAMPLES.rglob("*") if p.is_file()]
        self.assertGreaterEqual(len(files), 35)
        total = 0
        for path in files:
            result = MODULE.ingest(path.name, path.read_bytes())
            total += result.stats.total_events
        self.assertGreater(total, 7000)

    def test_normalization_fields(self):
        events = MODULE.ingest("w.xml", sample_bytes("Windows Event XML")).events
        failed = next(e for e in events if e.event_id == "4625" and e.source_ip)
        self.assertEqual(failed.source_ip, "198.51.100.23")
        self.assertIsNotNone(failed.username)
        suricata = MODULE.ingest("s.json", sample_bytes("Suricata JSON")).events
        alert = next(e for e in suricata if e.event_id)
        self.assertIsNotNone(alert.destination_port)
        ssh = MODULE.ingest("s.log", sample_bytes("Syslog RFC 3164")).events
        self.assertTrue(any(e.username and e.source_ip for e in ssh))

    def test_unmatched_events_preserved_and_benign_rate_low(self):
        benign = MODULE.ingest("b.xml", (SAMPLES / "windows" / "windows_02_benign_baseline.xml").read_bytes())
        self.assertLess(benign.stats.classification_rate, 5.0)
        self.assertGreater(benign.stats.unmatched_events, 250)
        self.assertEqual(len(benign.events), benign.stats.total_events)
        self.assertTrue(any(not e.is_matched for e in benign.events))

    def test_classification_examples(self):
        events = MODULE.ingest("e.json", sample_bytes("EDR JSON")).events
        techniques = {e.technique_id for e in events if e.is_matched}
        self.assertTrue({"T1059.001", "T1003.001", "T1021.002", "T1070.001"} <= techniques)


class ErrorHandlingTests(unittest.TestCase):
    def test_empty_and_whitespace(self):
        for blob in (b"", b"   \n\n "):
            with self.assertRaises(FileValidationError):
                MODULE.ingest("x.log", blob)

    def test_oversized_and_binary_and_extension(self):
        with self.assertRaises(FileValidationError):
            LogIngestionModule(max_bytes=10).ingest("x.log", b"a" * 50)
        with self.assertRaises(FileValidationError):
            MODULE.ingest("x.log", b"\x00\x01\x02binary" * 10)
        self.assertEqual(MODULE.ingest("x.exe", b"hello world").stats.detected_format, "Generic text log")  # any extension is accepted

    def test_unknown_text_is_accepted_as_generic_log_and_still_classified(self):
        blob = (b"2026-08-03 06:01:02 host1 started job\n2026-08-03 06:02:03 host1 user=bob ran mimikatz sekurlsa::logonpasswords from 10.1.1.5\n"
                b"free text line without structure\n")
        result = MODULE.ingest("custom.out", blob)
        self.assertEqual(result.stats.detected_format, "Generic text log")
        self.assertEqual((result.stats.total_events, result.stats.matched_events), (3, 1))
        hit = next(e for e in result.events if e.is_matched)
        self.assertEqual((hit.technique_id, hit.username, hit.source_ip), ("T1003.001", "bob", "10.1.1.5"))
        self.assertIsNotNone(hit.timestamp)

    def test_malformed_json_lines_are_skipped_not_fatal(self):
        good = sample_bytes("Suricata JSON").decode().splitlines()[:5]
        blob = "\n".join(good[:2] + ["{not json", "[1,2"] + good[2:]).encode()
        result = MODULE.ingest("m.json", blob)
        self.assertEqual(result.stats.skipped_records, 2)
        self.assertEqual(result.stats.total_events, 5)

    def test_all_malformed_raises_parse_error(self):
        with self.assertRaises(ParseError):
            MODULE.ingest("m.json", b'{"dest_ip": \n{"flow_id": oops\n')

    def test_malformed_xml_block_skipped_and_entities_rejected(self):
        text = sample_bytes("Windows Event XML").decode().splitlines()
        blob = "\n".join(text[:3] + ['<Event><System><EventID>4624</EventID></Event>'] + text[3:5]
                         + ['<Event><!DOCTYPE x [<!ENTITY a "b">]><System/></Event>']).encode()
        outcome = parsers.parse_windows_xml(blob.decode())
        self.assertGreaterEqual(outcome.skipped, 2)
        self.assertEqual(len(outcome.records), 5)

    def test_invalid_csv_rows(self):
        header = "timestamp,device,action,protocol,src_ip,src_port,dst_ip,dst_port,bytes_out,bytes_in,rule,app,threat\n"
        blob = (header + "2026-08-03T06:00:00Z,fw,allow,TCP,10.0.0.1,1,10.0.0.2,80,10,10,r,web,\n,,,,,,,,,,,,\n").encode()
        result = MODULE.ingest("f.csv", blob)
        self.assertEqual((result.stats.total_events, result.stats.skipped_records), (1, 1))

    def test_missing_fields_do_not_crash(self):
        outcome = parsers.parse_suricata_json(json.dumps({"event_type": "alert", "dest_ip": "1.2.3.4"}))
        event = MODULE.normalize_event(outcome.records[0], 1, "Suricata JSON")
        self.assertIsNone(event.username)
        self.assertIsNone(event.timestamp)

    def test_safe_filenames(self):
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertNotIn("/", sanitize_filename("a/b\\c d?.log"))


if __name__ == "__main__":
    unittest.main()
