import json
import unittest
from tests.helpers import ROOT, get_pipeline
from core import mitre_kb
from core.errors import ScenarioSchemaError
from core.models import AttackScenario, SEVERITY_LEVELS
from core.scenario_loader import load_curated_scenarios


class ScenarioTests(unittest.TestCase):
    def test_loads_25_curated_scenarios(self):
        scenarios = load_curated_scenarios(ROOT / "data" / "scenarios")
        self.assertEqual(len(scenarios), 25)
        self.assertEqual(len({s.scenario_id for s in scenarios}), 25)

    def test_schema_and_kb_consistency(self):
        for scenario in load_curated_scenarios(ROOT / "data" / "scenarios"):
            self.assertIn(scenario.severity, SEVERITY_LEVELS)
            self.assertFalse(scenario.is_log_derived)
            self.assertGreaterEqual(len(scenario.chain_steps), 4)
            for step in scenario.chain_steps:
                technique = mitre_kb.get_technique(step.technique_id)
                self.assertIsNotNone(technique, step.technique_id)
                self.assertEqual(technique.tactic, step.tactic)

    def test_round_trip(self):
        scenario = get_pipeline().curated[0]
        self.assertEqual(AttackScenario.from_dict(json.loads(json.dumps(scenario.to_dict()))).to_dict(), scenario.to_dict())

    def test_invalid_schema_rejected(self):
        with self.assertRaises(ScenarioSchemaError):
            AttackScenario.from_dict({"scenario_id": "X"})
        with self.assertRaises(ScenarioSchemaError):
            AttackScenario.from_dict({"scenario_id": "X", "scenario_name": "n", "threat_actor": "a", "target_sector": "s",
                                      "severity": "Bogus", "is_log_derived": False, "chain_steps": []})

    def test_knowledge_base_size_and_threshold(self):
        self.assertGreaterEqual(len(mitre_kb.KNOWLEDGE_BASE), 60)
        self.assertEqual({t.tactic for t in mitre_kb.KNOWLEDGE_BASE.values()}, set(mitre_kb.TACTICS))
        self.assertIsNone(mitre_kb.classify_text("user opened the quarterly report in a browser"))
        match = mitre_kb.classify_text("procdump.exe -ma lsass.exe out.dmp")
        self.assertEqual(match.technique.technique_id, "T1003.001")
        self.assertEqual(mitre_kb.get_technique("T1003.001").estimated_risk_score, 9)


if __name__ == "__main__":
    unittest.main()
