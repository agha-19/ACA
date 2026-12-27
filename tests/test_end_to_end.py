import unittest
from tests.helpers import FORMAT_SAMPLES, get_pipeline


class EndToEndTests(unittest.TestCase):
    def test_full_pipeline_for_all_seven_formats(self):
        pipeline = get_pipeline()
        for fmt, path in FORMAT_SAMPLES.items():
            with self.subTest(fmt=fmt):
                analysis = pipeline.analyze_log(path.name, path.read_bytes())               # detect, parse, normalise, classify, sessionise, reconstruct
                self.assertEqual(analysis.stats["detected_format"], fmt)
                self.assertTrue(analysis.scenarios, "attack chain expected")
                scenario = analysis.scenarios[0]
                bundle = pipeline.analyze_scenario(scenario, analysis.stats)                 # predict + map
                self.assertIsNotNone(bundle.prediction, bundle.prediction_error)
                self.assertEqual(len(bundle.prediction.predictions), 5)
                self.assertEqual(len(bundle.mapping["steps"]), len(scenario.chain_steps))
                pdf = pipeline.generate_report(bundle, "e2e")                                # report
                self.assertTrue(pdf.startswith(b"%PDF") and len(pdf) > 15000)

    def test_curated_scenarios_all_analyse(self):
        pipeline = get_pipeline()
        for scenario in pipeline.curated:
            bundle = pipeline.analyze_scenario(scenario)
            self.assertIsNotNone(bundle.prediction)

    def test_multiple_files_are_merged_into_one_analysis(self):
        pipeline = get_pipeline()
        paths = [FORMAT_SAMPLES["Windows Event XML"], FORMAT_SAMPLES["Suricata JSON"]]
        analysis = pipeline.analyze_logs([(p.name, p.read_bytes()) for p in paths])
        self.assertEqual(analysis.stats["detected_format"], "Windows Event XML, Suricata JSON")
        self.assertEqual(len(analysis.stats["files"]), 2)
        self.assertEqual(len({e.event_uid for e in analysis.events}), len(analysis.events))
        self.assertTrue(analysis.scenarios)

    def test_benign_log_yields_friendly_no_chain(self):
        from tests.helpers import SAMPLES
        path = SAMPLES / "edr" / "edr_02_benign_baseline.json"
        analysis = get_pipeline().analyze_log(path.name, path.read_bytes())
        self.assertEqual(analysis.scenarios, [])
        self.assertTrue(analysis.summary()["notes"])


if __name__ == "__main__":
    unittest.main()
