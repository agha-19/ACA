import importlib.util
import json
import unittest
from tests.helpers import get_pipeline
from dashboard import view_models as vm


class DashboardDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = get_pipeline()
        cls.scenario = cls.pipeline.curated[0]
        cls.bundle = cls.pipeline.analyze_scenario(cls.scenario)
        cls.prediction = cls.bundle.prediction.to_dict()

    def test_bundles_are_json_serialisable(self):
        json.dumps(self.prediction)
        json.dumps(self.bundle.mapping)
        json.dumps(self.scenario.to_dict())

    def test_graph_layout_confirmed_vs_predicted(self):
        graph = vm.build_attack_graph(self.scenario, self.prediction)
        kinds = [n["kind"] for n in graph["nodes"]]
        self.assertEqual(kinds.count("confirmed"), len(self.scenario.chain_steps))
        self.assertEqual(kinds.count("predicted"), 3)
        predicted_edges = [e for e in graph["edges"] if e["predicted"]]
        self.assertEqual(len(predicted_edges), 3)
        self.assertEqual(len(graph["edges"]), len(self.scenario.chain_steps) - 1 + 3)
        xs = [n["x"] for n in graph["nodes"] if n["kind"] == "confirmed"]
        self.assertEqual(xs, sorted(xs))

    def test_graph_uses_only_needed_lanes_so_labels_do_not_collide(self):
        graph = vm.build_attack_graph(self.scenario, self.prediction)
        used = {n["tactic"] for n in graph["nodes"]}
        self.assertEqual(set(graph["lanes"]), used)
        self.assertLess(len(graph["lanes"]), 14)
        self.assertTrue(all(0 <= n["y"] < len(graph["lanes"]) for n in graph["nodes"]))

    def test_tables_and_cards(self):
        self.assertEqual(len(vm.timeline_rows(self.scenario)), len(self.scenario.chain_steps))
        self.assertEqual(len(vm.chain_detail_rows(self.scenario)), len(self.scenario.chain_steps))
        self.assertEqual(len(vm.prediction_cards(self.prediction)), 5)
        rows = vm.framework_rows(self.bundle.mapping)
        self.assertEqual(set(rows), {"kill_chain", "nist_csf", "nist_800_53", "iso_27001", "owasp", "d3fend", "diamond"})
        self.assertGreaterEqual(len(vm.summary_cards(self.scenario, self.prediction, None)), 5)

    def test_log_analysis_summary_and_event_rows(self):
        from tests.helpers import sample_bytes
        analysis = self.pipeline.analyze_log("w.xml", sample_bytes("Windows Event XML"))
        summary = analysis.summary()
        for key in ("detected_format", "total_events", "matched_events", "unmatched_events", "classification_rate", "sessions",
                    "derived_scenarios", "suspicious_events", "severity_distribution", "tactic_distribution"):
            self.assertIn(key, summary)
        rows = vm.event_rows([e.to_dict() for e in analysis.events if e.is_matched])
        self.assertTrue(rows and "technique" in rows[0])

    @unittest.skipUnless(importlib.util.find_spec("plotly"), "plotly not installed")
    def test_figures_build(self):
        from dashboard import visualizations as viz
        graph = vm.build_attack_graph(self.scenario, self.prediction)
        self.assertTrue(len(viz.attack_graph_figure(graph).data) >= 3)
        viz.timeline_figure(vm.timeline_rows(self.scenario))
        viz.prediction_figure(self.prediction)


if __name__ == "__main__":
    unittest.main()
