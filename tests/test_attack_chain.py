import unittest
from tests.helpers import SAMPLES, FORMAT_SAMPLES
from core.attack_chain import AttackChainReconstructor
from core.log_ingestor import LogIngestionModule
from core.mitre_kb import TACTIC_ORDER

INGEST, RECON = LogIngestionModule(), AttackChainReconstructor()


def reconstruct(path):
    result = INGEST.ingest(path.name, path.read_bytes())
    return result, RECON.reconstruct(result.events, path.name)


class AttackChainTests(unittest.TestCase):
    def test_chain_built_for_every_format(self):
        for fmt, path in FORMAT_SAMPLES.items():
            with self.subTest(fmt=fmt):
                _, outcome = reconstruct(path)
                self.assertGreaterEqual(len(outcome.scenarios), 1)
                scenario = outcome.scenarios[0]
                self.assertTrue(scenario.is_log_derived)
                self.assertGreaterEqual(len(scenario.chain_steps), 3)
                self.assertGreaterEqual(len(set(scenario.tactic_sequence())), 2)

    def test_steps_are_chronological_and_numbered(self):
        _, outcome = reconstruct(FORMAT_SAMPLES["Windows Event XML"])
        steps = outcome.scenarios[0].chain_steps
        times = [s.timestamp for s in steps]
        self.assertEqual(times, sorted(times))
        self.assertEqual([s.step_number for s in steps], list(range(1, len(steps) + 1)))
        self.assertTrue(all(s.source_event_ids and s.match_confidence for s in steps))

    def test_windows_storyline_reconstructed(self):
        _, outcome = reconstruct(FORMAT_SAMPLES["Windows Event XML"])
        ids = [s.technique_id for s in outcome.scenarios[0].chain_steps]
        for expected in ("T1110", "T1059.001", "T1003.001", "T1021.002", "T1070.001"):
            self.assertIn(expected, ids)
        self.assertLess(ids.index("T1059.001"), ids.index("T1003.001"))

    def test_repeated_events_are_collapsed(self):
        result, outcome = reconstruct(FORMAT_SAMPLES["Windows Event XML"])
        brute = next(s for s in outcome.scenarios[0].chain_steps if s.technique_id == "T1110")
        self.assertGreater(len(brute.source_event_ids), 20)
        self.assertLess(len(outcome.scenarios[0].chain_steps), 20)

    def test_recon_noise_and_benign_produce_no_chain(self):
        for path in (SAMPLES / "suricata" / "suricata_04_recon_noise_only.json", SAMPLES / "syslog_rfc3164" / "syslog3164_04_recon_noise_only.log",
                     SAMPLES / "windows" / "windows_02_benign_baseline.xml", SAMPLES / "firewall" / "firewall_02_benign_baseline.csv"):
            with self.subTest(file=path.name):
                _, outcome = reconstruct(path)
                self.assertEqual(outcome.scenarios, [])
                self.assertTrue(outcome.notes)

    def test_group_events_by_session_separates_unrelated_entities(self):
        result = INGEST.ingest("x.log", FORMAT_SAMPLES["Syslog RFC 3164"].read_bytes())
        sessions = RECON.group_events_by_session(result.events)
        self.assertGreaterEqual(len(sessions), 1)
        self.assertTrue(all(all(e.is_matched for e in s) for s in sessions))

    def test_scenario_composition_and_metadata(self):
        _, outcome = reconstruct(FORMAT_SAMPLES["Suricata JSON"])
        scenario = outcome.scenarios[0]
        self.assertTrue(scenario.scenario_id.startswith("LOG-"))
        self.assertEqual(scenario.metadata["source_file"], FORMAT_SAMPLES["Suricata JSON"].name)
        self.assertIn(scenario.severity, ("High", "Critical"))

    def test_subnet_linkage_and_global_fallback(self):
        from core.models import NormalizedEvent
        keys = AttackChainReconstructor._session_keys(NormalizedEvent(event_uid="E1", source_ip="198.51.100.23", source_format="Suricata JSON"))
        self.assertIn(("subnet", "198.51.100"), keys)
        self.assertEqual(AttackChainReconstructor._session_keys(NormalizedEvent(event_uid="E2")), [("global", "unattributed")])

    def test_long_dwell_stays_one_chain(self):
        _, outcome = reconstruct(SAMPLES / "windows" / "windows_05_longdwell_apt.xml")
        self.assertEqual(len(outcome.scenarios), 1)


if __name__ == "__main__":
    unittest.main()
