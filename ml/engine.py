
from __future__ import annotations

import logging
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from core import mitre_kb
from core.errors import PredictionError
from core.mitre_kb import TACTICS
from core.models import AttackScenario
from ml.feature_engineering import (TransitionSample, build_transition_samples, sample_from_stages, scenario_stages)
from ml.markov_model import MarkovChainModel
from ml.ngram_model import NGramModel
from ml.xgb_model import TacticXGBModel

LOGGER = logging.getLogger(__name__)
MODEL_WEIGHTS = {"markov": 0.40, "xgboost": 0.40, "ngram": 0.20}
MAX_CANDIDATE_TECHNIQUES = 3
HIGH_SCORE, MEDIUM_SCORE, HIGH_MARGIN = 0.40, 0.25, 0.10


@dataclass
class Prediction:
    rank: int
    tactic: str
    candidate_techniques: List[Dict[str, str]]
    ensemble_score: float
    confidence_pct: int
    confidence_band: str
    model_scores: Dict[str, float]
    model_contributions: Dict[str, float]
    reasoning: List[str]
    supporting_context: Dict[str, Any]
    calibrated_probability: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class PredictionResult:
    scenario_id: str
    current_tactic: str
    recent_history: List[str]
    predictions: List[Prediction]
    model_metadata: Dict[str, Any]
    technique_predictions: List[Dict[str, Any]] = field(default_factory=list)
    caveat: str = ("Confidence is a temperature-calibrated probability fitted on out-of-fold predictions of a small synthetic "
                   "corpus (see validation). Treat it as an investigative hint, not a guarantee.")

    def to_dict(self) -> Dict[str, Any]:
        return {"scenario_id": self.scenario_id, "current_tactic": self.current_tactic, "recent_history": self.recent_history,
                "predictions": [p.to_dict() for p in self.predictions], "technique_predictions": self.technique_predictions,
                "model_metadata": self.model_metadata, "caveat": self.caveat}


@dataclass
class TrainingSummary:
    scenario_count: int = 0
    transition_count: int = 0
    class_distribution: Dict[str, int] = field(default_factory=dict)
    provenance: str = "curated scenarios only (log-derived scenarios excluded to prevent leakage)"


class EnsemblePredictor:
    def __init__(self, random_state: int = 42, prefer_xgboost: bool = True, use_domain_prior: bool = True) -> None:
        self.random_state = random_state
        self.markov = MarkovChainModel(use_domain_prior=use_domain_prior)
        self.xgb = TacticXGBModel(random_state=random_state, prefer_xgboost=prefer_xgboost)
        self.ngram = NGramModel()
        self.summary = TrainingSummary()
        self.validation: Optional[Dict[str, Any]] = None
        self.temperature = 1.0
        self._technique_counts: Dict[str, Counter] = defaultdict(Counter)
        self._trained = False

    # ------------------------------------------------------------------ training
    def train(self, scenarios: Sequence[AttackScenario]) -> TrainingSummary:
        samples = build_transition_samples(scenarios)
        if len(samples) < 10:
            raise PredictionError("Not enough curated transitions to train the prediction models.",
                                  f"only {len(samples)} transition samples")
        self._fit_models(samples)
        self._technique_counts = defaultdict(Counter)
        for scenario in scenarios:
            if scenario.is_log_derived:
                continue
            for stage in scenario_stages(scenario):
                self._technique_counts[stage.tactic][stage.technique_id] += 1
        self.summary = TrainingSummary(
            scenario_count=len({s.scenario_id for s in samples}), transition_count=len(samples),
            class_distribution=dict(Counter(s.next_tactic for s in samples).most_common()))
        self._trained = True
        LOGGER.info("Trained ensemble on %d transitions (xgb backend: %s)", len(samples), self.xgb.backend)
        return self.summary

    def _fit_models(self, samples: Sequence[TransitionSample]) -> None:
        self.markov.fit(samples)
        self.xgb.fit(samples)
        self.ngram.fit(samples)

    # ------------------------------------------------------------------ scoring
    def score_sample(self, sample: TransitionSample) -> Dict[str, Dict[str, float]]:
        """Per-model distributions plus the weighted ensemble distribution."""
        distributions = {"markov": self.markov.predict_proba(sample.current_tactic),
                         "xgboost": self.xgb.predict_proba(sample),
                         "ngram": self.ngram.predict_proba(sample.history)}
        distributions["ensemble"] = {
            tactic: sum(MODEL_WEIGHTS[name] * distributions[name][tactic] for name in MODEL_WEIGHTS) for tactic in TACTICS}
        return distributions

    def calibrate(self, raw_scores: Sequence[float]) -> List[float]:
        """Temperature scaling: renormalise over candidate tactics, then p**(1/T) (T fitted in ml.evaluation)."""
        total = sum(raw_scores) or 1.0
        powered = [(score / total) ** (1.0 / self.temperature) for score in raw_scores]
        norm = sum(powered) or 1.0
        return [value / norm for value in powered]

    def compute_confidence_score(self, calibrated: float, margin: float) -> Dict[str, Any]:
        """Prediction confidence = calibrated probability (%), with a Low/Medium/High band."""
        band = "High" if calibrated >= HIGH_SCORE and margin >= HIGH_MARGIN else "Medium" if calibrated >= MEDIUM_SCORE else "Low"
        return {"pct": int(round(calibrated * 100)), "band": band}

    # ------------------------------------------------------------------ prediction
    def predict_next_step(self, scenario: AttackScenario, top_k: int = 5) -> PredictionResult:
        if not self._trained:
            raise PredictionError("The prediction models are not trained yet.")
        stages = scenario_stages(scenario)
        if not stages:
            raise PredictionError("The scenario has no attack steps to predict from.")
        try:
            sample = sample_from_stages(scenario, stages, len(stages) - 1)
            distributions = self.score_sample(sample)
        except Exception as exc:  # defensive: model internals must not leak to the UI
            LOGGER.exception("Prediction failed")
            raise PredictionError("The prediction models failed to produce a result.", repr(exc)) from exc
        current = sample.current_tactic
        ranked = sorted((t for t in TACTICS if t != current), key=lambda t: (-distributions["ensemble"][t], TACTICS.index(t)))
        calibrated = self.calibrate([distributions["ensemble"][t] for t in ranked])
        predictions = []
        for rank, tactic in enumerate(ranked[:top_k], start=1):
            score = distributions["ensemble"][tactic]
            next_cal = calibrated[rank] if rank < len(ranked) else 0.0
            confidence = self.compute_confidence_score(calibrated[rank - 1], calibrated[rank - 1] - next_cal)
            scores = {name: round(distributions[name][tactic], 4) for name in MODEL_WEIGHTS}
            predictions.append(Prediction(
                rank=rank, tactic=tactic, candidate_techniques=self._candidate_techniques(tactic),
                ensemble_score=round(score, 4), confidence_pct=confidence["pct"], confidence_band=confidence["band"],
                model_scores=scores, model_contributions={n: round(MODEL_WEIGHTS[n] * scores[n], 4) for n in MODEL_WEIGHTS},
                reasoning=self.provide_reasoning(sample, tactic, distributions, ranked),
                supporting_context={"current_tactic": current, "recent_history": list(sample.history[-3:]),
                                    "ngram_context": self.ngram.context_used(sample.history),
                                    "corpus_transitions": self.markov.observed_transitions(current, tactic)},
                calibrated_probability=round(calibrated[rank - 1], 4)))
        return PredictionResult(scenario_id=scenario.scenario_id, current_tactic=current,
                                recent_history=list(sample.history), predictions=predictions,
                                model_metadata=self.model_metadata(), technique_predictions=self._technique_predictions(predictions))

    def _technique_predictions(self, predictions: List[Prediction], top_n: int = 5) -> List[Dict[str, Any]]:
        """Next-technique ranking = P(tactic) x P(technique | tactic) (corpus frequency, Laplace k=0.5)."""
        rows = []
        for prediction in predictions:
            techniques = mitre_kb.techniques_for_tactic(prediction.tactic)
            counts = self._technique_counts.get(prediction.tactic, Counter())
            total = sum(counts.values())
            for technique in techniques:
                conditional = (counts.get(technique.technique_id, 0) + 0.5) / (total + 0.5 * len(techniques))
                rows.append({"technique_id": technique.technique_id, "name": technique.name, "tactic": prediction.tactic,
                             "probability": round(prediction.calibrated_probability * conditional, 4)})
        return sorted(rows, key=lambda row: -row["probability"])[:top_n]

    def _candidate_techniques(self, tactic: str) -> List[Dict[str, str]]:
        candidates: List[Dict[str, str]] = []
        for technique_id, _ in self._technique_counts.get(tactic, Counter()).most_common(MAX_CANDIDATE_TECHNIQUES):
            technique = mitre_kb.get_technique(technique_id)
            if technique:
                candidates.append({"technique_id": technique_id, "name": technique.name, "source": "seen in training scenarios"})
        if len(candidates) < MAX_CANDIDATE_TECHNIQUES:
            known = {c["technique_id"] for c in candidates}
            extra = sorted((t for t in mitre_kb.techniques_for_tactic(tactic) if t.technique_id not in known),
                           key=lambda t: (-t.estimated_risk_score, t.technique_id))
            for technique in extra[: MAX_CANDIDATE_TECHNIQUES - len(candidates)]:
                candidates.append({"technique_id": technique.technique_id, "name": technique.name, "source": "knowledge base (highest estimated risk)"})
        return candidates

    # ------------------------------------------------------------------ reasoning
    def provide_reasoning(self, sample: TransitionSample, tactic: str, distributions: Dict[str, Dict[str, float]],
                          ranked: List[str]) -> List[str]:
        current, history = sample.current_tactic, list(sample.history)
        scores = {name: distributions[name][tactic] for name in MODEL_WEIGHTS}
        counts = self.markov.observed_transitions(current, tactic)
        reasons = [f"Recent tactic history: {' -> '.join(history[-4:])}. The chain currently sits in '{current}'."]
        reasons.append(
            f"Markov (weight 40%): P({tactic} | {current}) = {scores['markov']:.2f}, contributing {0.4 * scores['markov']:.3f}. "
            f"In the training corpus {counts['to_next']} of {counts['from_current']} observed transitions out of '{current}' went to '{tactic}'"
            + (" (plus a small canonical-kill-chain prior)." if self.markov.use_domain_prior else "."))
        reasons.append(
            f"{self.xgb.backend.split(' ')[0]} (weight 40%): feature-based score {scores['xgboost']:.2f}, contributing {0.4 * scores['xgboost']:.3f}. "
            "It weighs the current/previous tactic, kill-chain position, severity and stage depth.")
        reasons.append(
            f"N-gram (weight 20%): {self.ngram.context_used(sample.history)} context scored {scores['ngram']:.2f}, contributing {0.2 * scores['ngram']:.3f}"
            + (" using the last two tactics." if self.ngram.context_used(sample.history) == "trigram" else " using the last tactic only."))
        top_choices = {name: max((t for t in TACTICS if t != current), key=lambda t: distributions[name][t]) for name in MODEL_WEIGHTS}
        agreeing = [name for name, choice in top_choices.items() if choice == tactic]
        reasons.append(f"Model agreement: {len(agreeing)} of 3 models rank '{tactic}' first"
                       + (f" ({', '.join(agreeing)})." if agreeing else "; it is ranked by the blended score instead."))
        order_now, order_next = mitre_kb.TACTIC_ORDER.get(current, 0), mitre_kb.TACTIC_ORDER.get(tactic, 0)
        direction = ("moves forward along the typical ATT&CK tactic order" if order_next > order_now
                     else "returns to an earlier stage, which happens when attackers loop back (e.g. more discovery or credential theft)")
        reasons.append(f"Plausibility: moving to '{tactic}' {direction}. This is a statistical hint, not evidence that the step will occur.")
        return reasons

    # ------------------------------------------------------------------ metadata
    def model_feature_importance(self) -> List[Dict[str, Any]]:
        return self.xgb.feature_importance()

    def model_metadata(self) -> Dict[str, Any]:
        return {
            "weights": dict(MODEL_WEIGHTS), "random_state": self.random_state,
            "markov": {"smoothing_k": self.markov.smoothing_k, "domain_prior": self.markov.use_domain_prior,
                       "note": "HYBRID: learned transitions plus a small canonical kill-chain prior" if self.markov.use_domain_prior else "purely learned"},
            "xgboost": self.xgb.hyperparameters(), "ngram": {"smoothing_k": self.ngram.smoothing_k, "orders": "trigram with bigram backoff"},
            "training": {"scenarios": self.summary.scenario_count, "transitions": self.summary.transition_count,
                         "class_distribution": self.summary.class_distribution, "provenance": self.summary.provenance},
            "model_feature_importance": self.model_feature_importance(), "validation": self.validation,
            "calibration_temperature": self.temperature, "determinism": "Fixed seeds; exact floating-point output can vary across library versions/platforms.",
        }
