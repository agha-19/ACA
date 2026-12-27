import unittest
from tests.helpers import get_pipeline
from core.threat_frameworks import FRAMEWORK_PROVENANCE, KILL_CHAIN_PHASES, CSF_FUNCTIONS, MultiFrameworkMapper


class FrameworkTests(unittest.TestCase):
    def setUp(self):
        self.mapper = MultiFrameworkMapper()
        self.scenarios = {s.scenario_id: s for s in get_pipeline().curated}

    def test_eight_frameworks_with_provenance(self):
        self.assertEqual(len(FRAMEWORK_PROVENANCE), 8)
        self.assertEqual(FRAMEWORK_PROVENANCE["MITRE ATT&CK"]["basis"], "Official terminology")
        for name, info in FRAMEWORK_PROVENANCE.items():
            if name not in ("MITRE ATT&CK", "Diamond Model"):
                self.assertEqual(info["basis"], "Project-defined mapping", name)
        self.assertEqual(FRAMEWORK_PROVENANCE["Diamond Model"]["basis"], "Derived")

    def test_every_step_mapped_to_all_frameworks(self):
        for scenario in self.scenarios.values():
            mapping = self.mapper.map_scenario(scenario)
            self.assertEqual(len(mapping["steps"]), len(scenario.chain_steps))
            for item in mapping["steps"]:
                self.assertIn(item["kill_chain"]["phase"], KILL_CHAIN_PHASES)
                self.assertTrue(item["nist_csf"] and item["nist_800_53"] and item["iso_27001"] and item["d3fend"])
                self.assertTrue(all(f["function"] in CSF_FUNCTIONS for f in item["nist_csf"]))
                self.assertEqual(set(item["diamond"]), {"adversary", "capability", "infrastructure", "victim"})
            self.assertEqual(sum(mapping["summary"]["kill_chain_counts"].values()), len(scenario.chain_steps))

    def test_owasp_only_for_web_relevant_techniques(self):
        web = self.mapper.map_scenario(self.scenarios["SC024"])["summary"]
        self.assertIn("A03:2021", web["owasp"])
        step_owasp = {i["mitre_attack"]["technique_id"]: i["owasp"] for i in self.mapper.map_scenario(self.scenarios["SC024"])["steps"]}
        self.assertEqual(step_owasp["T1005"], [])
        self.assertEqual(step_owasp["T1560.001"], [])
        none_web = self.mapper.map_scenario(self.scenarios["SC022"])["summary"]
        self.assertTrue(none_web["owasp_note"] or none_web["owasp"])

    def test_recommendations_and_disclaimer(self):
        mapping = self.mapper.map_scenario(self.scenarios["SC002"])
        self.assertGreaterEqual(len(mapping["recommendations"]), 5)
        self.assertIn("not guaranteed", mapping["recommendation_disclaimer"])
        self.assertTrue(any("backup" in r["recommendation"].lower() for r in mapping["recommendations"]))


if __name__ == "__main__":
    unittest.main()
