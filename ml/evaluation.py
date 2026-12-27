
from __future__ import annotations

import math
from collections import Counter
from typing import Any, Dict, List, Sequence, Tuple

from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

from core.models import AttackScenario
from core.mitre_kb import TACTICS
from ml.engine import EnsemblePredictor
from ml.feature_engineering import TransitionSample, build_transition_samples

MODELS = ("markov", "xgboost", "ngram", "ensemble")
SMALL_DATASET_NOTE = ("Very small synthetic dataset: scores are indicative only, have high variance, "
                      "and must not be read as production-grade accuracy.")


def split_scenarios(scenarios: Sequence[AttackScenario]) -> Tuple[List[AttackScenario], List[AttackScenario], List[AttackScenario]]:
    """Deterministic 60/20/20-style split by sorted scenario id (index % 5)."""
    curated = sorted((s for s in scenarios if not s.is_log_derived), key=lambda s: s.scenario_id)
    train = [s for i, s in enumerate(curated) if i % 5 < 3]
    validation = [s for i, s in enumerate(curated) if i % 5 == 3]
    test = [s for i, s in enumerate(curated) if i % 5 == 4]
    return train, validation, test


def _predict_labels(predictor: EnsemblePredictor, samples: Sequence[TransitionSample]) -> Dict[str, Dict[str, list]]:
    output = {m: {"top1": [], "top3_hit": []} for m in MODELS}
    for sample in samples:
        distributions = predictor.score_sample(sample)
        for model in MODELS:
            candidates = [t for t in TACTICS if t != sample.current_tactic]
            ranked = sorted(candidates, key=lambda t: (-distributions[model][t], TACTICS.index(t)))
            output[model]["top1"].append(ranked[0])
            output[model]["top3_hit"].append(sample.next_tactic in ranked[:3])
    return output


def _candidate_probs(predictor: EnsemblePredictor, sample: TransitionSample) -> Tuple[List[float], int]:
    candidates = [t for t in TACTICS if t != sample.current_tactic]
    ensemble = predictor.score_sample(sample)["ensemble"]
    raw = [ensemble[t] for t in candidates]
    total = sum(raw)
    return [value / total for value in raw], candidates.index(sample.next_tactic)


def _temper(probabilities: List[float], temperature: float) -> List[float]:
    powered = [p ** (1.0 / temperature) for p in probabilities]
    total = sum(powered)
    return [value / total for value in powered]


def fit_calibration(items: List[Tuple[List[float], int]]) -> Dict[str, Any]:
    """Temperature scaling on out-of-fold ensemble probabilities (minimise log loss) + ECE before/after."""
    def nll(temperature: float) -> float:
        return -sum(math.log(max(_temper(p, temperature)[y], 1e-12)) for p, y in items) / len(items)

    def ece(temperature: float, bins: int = 5) -> float:
        buckets: Dict[int, List[Tuple[float, bool]]] = {}
        for p, y in items:
            q = _temper(p, temperature)
            top = max(range(len(q)), key=q.__getitem__)
            buckets.setdefault(min(int(q[top] * bins), bins - 1), []).append((q[top], top == y))
        return sum(abs(sum(c for _, c in b) / len(b) - sum(q for q, _ in b) / len(b)) * len(b) for b in buckets.values()) / len(items)

    base_ece = ece(1.0)
    candidates = [round(0.4 + 0.1 * i, 2) for i in range(27)]
    valid_candidates = [t for t in candidates if ece(t) <= base_ece + 1e-6]
    best = min(valid_candidates, key=nll) if valid_candidates else 1.0
    return {"temperature": round(best, 2), "nll_before": round(nll(1.0), 3), "nll_after": round(nll(best), 3),
            "ece_before": round(base_ece, 3), "ece_after": round(ece(best), 3), "samples": len(items),
            "note": "One parameter fitted on the same out-of-fold predictions it is scored on (small synthetic corpus): indicative only."}


def _metrics(truth: List[str], predicted: List[str], top3: List[bool]) -> Dict[str, Any]:
    labels = [t for t in TACTICS if t in set(truth) | set(predicted)]
    precision, recall, f1, _ = precision_recall_fscore_support(truth, predicted, labels=labels, average="macro", zero_division=0)
    return {"accuracy": round(float(accuracy_score(truth, predicted)), 3), "top3_accuracy": round(sum(top3) / len(top3), 3),
            "macro_precision": round(float(precision), 3), "macro_recall": round(float(recall), 3), "macro_f1": round(float(f1), 3),
            "labels": labels, "confusion_matrix": confusion_matrix(truth, predicted, labels=labels).tolist()}


def _report(truth: List[str], per_model: Dict[str, Dict[str, list]], extra: Dict[str, Any]) -> Dict[str, Any]:
    report = {"samples": len(truth), "class_distribution": dict(Counter(truth).most_common()), "models": {}, "note": SMALL_DATASET_NOTE}
    for model in MODELS:
        report["models"][model] = _metrics(truth, per_model[model]["top1"], per_model[model]["top3_hit"])
    report["majority_class_baseline_accuracy"] = round(Counter(truth).most_common(1)[0][1] / len(truth), 3)
    report.update(extra)
    return report


def evaluate_grouped_cv(scenarios: Sequence[AttackScenario], n_splits: int = 5, random_state: int = 42,
                        prefer_xgboost: bool = True) -> Dict[str, Any]:
    curated = sorted((s for s in scenarios if not s.is_log_derived), key=lambda s: s.scenario_id)
    truth: List[str] = []
    collected = {m: {"top1": [], "top3_hit": []} for m in MODELS}
    calibration_items: List[Tuple[List[float], int]] = []
    for fold in range(n_splits):
        train = [s for i, s in enumerate(curated) if i % n_splits != fold]
        test = [s for i, s in enumerate(curated) if i % n_splits == fold]
        predictor = EnsemblePredictor(random_state=random_state, prefer_xgboost=prefer_xgboost)
        predictor.train(train)
        samples = build_transition_samples(test)
        result = _predict_labels(predictor, samples)
        truth += [s.next_tactic for s in samples]
        calibration_items += [_candidate_probs(predictor, s) for s in samples]
        for model in MODELS:
            collected[model]["top1"] += result[model]["top1"]
            collected[model]["top3_hit"] += result[model]["top3_hit"]
    return _report(truth, collected, {"method": f"{n_splits}-fold cross-validation grouped by scenario",
                                      "xgboost_backend": predictor.xgb.backend,
                                      "calibration": fit_calibration(calibration_items)})


def evaluate_holdout(scenarios: Sequence[AttackScenario], random_state: int = 42, prefer_xgboost: bool = True) -> Dict[str, Any]:
    train, validation, test = split_scenarios(scenarios)
    predictor = EnsemblePredictor(random_state=random_state, prefer_xgboost=prefer_xgboost)
    predictor.train(train)
    reports = {}
    for name, part in (("validation", validation), ("test", test)):
        samples = build_transition_samples(part)
        result = _predict_labels(predictor, samples)
        reports[name] = _report([s.next_tactic for s in samples], result, {"scenarios": [s.scenario_id for s in part]})
    return {"method": "deterministic scenario-level train/validation/test split", "train_scenarios": [s.scenario_id for s in train],
            "validation": reports["validation"], "test": reports["test"], "xgboost_backend": predictor.xgb.backend}


def run_full_validation(scenarios: Sequence[AttackScenario], random_state: int = 42, prefer_xgboost: bool = True) -> Dict[str, Any]:
    return {"grouped_cv": evaluate_grouped_cv(scenarios, random_state=random_state, prefer_xgboost=prefer_xgboost),
            "holdout": evaluate_holdout(scenarios, random_state=random_state, prefer_xgboost=prefer_xgboost)}
