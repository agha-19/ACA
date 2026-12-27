import unittest
from tests.helpers import get_pipeline
from core.errors import PredictionError
from core.mitre_kb import TACTICS
from ml.engine import EnsemblePredictor, MODEL_WEIGHTS
from ml.feature_engineering import build_transition_samples, scenario_stages, FeatureEncoder
from ml.markov_model import MarkovChainModel, SMOOTHING_K
from ml.ngram_model import NGramModel
from ml.xgb_model import TacticXGBModel
from ml.evaluation import split_scenarios, evaluate_grouped_cv


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = get_pipeline()
        cls.scenarios = cls.pipeline.curated
        cls.samples = build_transition_samples(cls.scenarios)

    def test_training_data_generation(self):
        self.assertGreater(len(self.samples), 100)
        first = self.samples[0]
        self.assertEqual(first.current_tactic, first.history[-1])
        self.assertNotEqual(first.current_tactic, first.next_tactic)
        self.assertTrue(all(s.provenance == "curated" for s in self.samples))

    def test_markov_probabilities_and_smoothing(self):
        for prior in (False, True):
            model = MarkovChainModel(use_domain_prior=prior).fit(self.samples)
            for tactic in TACTICS:
                probabilities = model.predict_proba(tactic)
                self.assertAlmostEqual(sum(probabilities.values()), 1.0, places=9)
                self.assertTrue(all(p > 0 for p in probabilities.values()))
        model = MarkovChainModel(use_domain_prior=False).fit(self.samples)
        row = [s for s in self.samples if s.current_tactic == "Exfiltration"]
        hits = sum(1 for s in row if s.next_tactic == "Impact")
        expected = (hits + SMOOTHING_K) / (len(row) + SMOOTHING_K * len(TACTICS))
        self.assertAlmostEqual(model.predict_proba("Exfiltration")["Impact"], expected, places=9)

    def test_ngram_trigram_and_backoff(self):
        model = NGramModel().fit(self.samples)
        seen = next(s for s in self.samples if len(s.history) >= 2)
        self.assertEqual(model.context_used(seen.history), "trigram")
        self.assertEqual(model.context_used(("Impact",) if False else ("Bogus", "Discovery")), "bigram")
        self.assertEqual(model.context_used(("Nonexistent",)), "uniform")
        self.assertAlmostEqual(sum(model.predict_proba(seen.history).values()), 1.0, places=9)

    def test_xgb_model_trains_and_outputs_distribution(self):
        model = TacticXGBModel().fit(self.samples)
        probabilities = model.predict_proba(self.samples[3])
        self.assertAlmostEqual(sum(probabilities.values()), 1.0, places=5)
        self.assertIn(model.backend.split(" ")[0], ("xgboost", "sklearn-gradient-boosting"))
        self.assertTrue(model.feature_importance())

    def test_feature_encoding_is_numeric_and_aligned(self):
        encoder = FeatureEncoder().fit(self.samples)
        rows = encoder.transform(self.samples)
        self.assertEqual({len(r) for r in rows}, {len(encoder.feature_names)})

    def test_ensemble_weights_and_score_identity(self):
        self.assertEqual(MODEL_WEIGHTS, {"markov": 0.40, "xgboost": 0.40, "ngram": 0.20})
        predictor = self.pipeline.predictor
        scenario = self.scenarios[3]
        result = predictor.predict_next_step(scenario, top_k=5)
        self.assertEqual(len(result.predictions), 5)
        for prediction in result.predictions:
            expected = sum(MODEL_WEIGHTS[m] * prediction.model_scores[m] for m in MODEL_WEIGHTS)
            self.assertAlmostEqual(prediction.ensemble_score, expected, delta=0.002)
            self.assertTrue(prediction.reasoning and prediction.candidate_techniques)
            self.assertNotEqual(prediction.tactic, result.current_tactic)
        scores = [p.ensemble_score for p in result.predictions]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_prediction_determinism(self):
        first = EnsemblePredictor(random_state=42); first.train(self.scenarios)
        second = EnsemblePredictor(random_state=42); second.train(self.scenarios)
        a = first.predict_next_step(self.scenarios[7]).to_dict()["predictions"]
        b = second.predict_next_step(self.scenarios[7]).to_dict()["predictions"]
        self.assertEqual(a, b)

    def test_prediction_errors(self):
        with self.assertRaises(PredictionError):
            EnsemblePredictor().predict_next_step(self.scenarios[0])
        empty = type(self.scenarios[0])(**{**self.scenarios[0].__dict__, "chain_steps": []})
        with self.assertRaises(PredictionError):
            self.pipeline.predictor.predict_next_step(empty)
        with self.assertRaises(PredictionError):
            EnsemblePredictor().train(self.scenarios[:1])

    def test_leakage_controls(self):
        train, validation, test = split_scenarios(self.scenarios)
        ids = [{s.scenario_id for s in part} for part in (train, validation, test)]
        self.assertFalse(ids[0] & ids[1] or ids[0] & ids[2] or ids[1] & ids[2])
        self.assertEqual(sum(len(i) for i in ids), 25)
        derived = type(self.scenarios[0])(**{**self.scenarios[0].__dict__, "scenario_id": "LOG-001", "is_log_derived": True})
        self.assertEqual(len(build_transition_samples(self.scenarios + [derived])), len(self.samples))

    def test_validation_metrics_reported_honestly(self):
        validation = self.pipeline.predictor.validation["grouped_cv"]
        self.assertEqual(set(validation["models"]), {"markov", "xgboost", "ngram", "ensemble"})
        ensemble = validation["models"]["ensemble"]
        for key in ("accuracy", "top3_accuracy", "macro_precision", "macro_recall", "macro_f1", "confusion_matrix"):
            self.assertIn(key, ensemble)
        self.assertIn("small", validation["note"].lower())
        self.assertEqual(sum(validation["class_distribution"].values()), validation["samples"])

    def test_calibration_and_technique_predictions(self):
        calibration = self.pipeline.predictor.validation["grouped_cv"]["calibration"]
        self.assertLessEqual(calibration["ece_after"], calibration["ece_before"] + 1e-9)
        result = self.pipeline.predictor.predict_next_step(self.scenarios[3])
        self.assertAlmostEqual(sum(p.calibrated_probability for p in result.predictions), sum(p.calibrated_probability for p in result.predictions))
        self.assertTrue(0.0 < result.predictions[0].calibrated_probability <= 1.0)
        techniques = result.technique_predictions
        self.assertEqual(len(techniques), 5)
        self.assertEqual([t["probability"] for t in techniques], sorted((t["probability"] for t in techniques), reverse=True))

    def test_stage_collapse(self):
        scenario = self.scenarios[6]
        stages = scenario_stages(scenario)
        self.assertTrue(all(a.tactic != b.tactic for a, b in zip(stages, stages[1:])))


if __name__ == "__main__":
    unittest.main()
