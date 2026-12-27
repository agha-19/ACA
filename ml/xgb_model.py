from __future__ import annotations

from typing import Any, Dict, List, Sequence

import numpy as np

from core.mitre_kb import TACTICS
from ml.feature_engineering import FeatureEncoder, TransitionSample

try:  # pragma: no cover - depends on environment
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except Exception:  # ImportError or broken binary install
    XGBClassifier = None
    XGBOOST_AVAILABLE = False

BACKEND_XGBOOST = "xgboost"
BACKEND_FALLBACK = "sklearn-gradient-boosting (xgboost unavailable)"


class TacticXGBModel:
    def __init__(self, random_state: int = 42, n_estimators: int = 60, max_depth: int = 3,
                 learning_rate: float = 0.15, prefer_xgboost: bool = True) -> None:
        self.random_state = random_state
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate
        self.backend = BACKEND_XGBOOST if (prefer_xgboost and XGBOOST_AVAILABLE) else BACKEND_FALLBACK
        self.encoder = FeatureEncoder()
        self.classes_: List[str] = []
        self._model: Any = None

    def hyperparameters(self) -> Dict[str, Any]:
        return {"backend": self.backend, "random_state": self.random_state, "n_estimators": self.n_estimators,
                "max_depth": self.max_depth, "learning_rate": self.learning_rate}

    def _build(self, n_classes: int) -> Any:
        if self.backend == BACKEND_XGBOOST:
            return XGBClassifier(objective="multi:softprob", n_estimators=self.n_estimators, max_depth=self.max_depth,
                                 learning_rate=self.learning_rate, subsample=0.9, colsample_bytree=0.9, reg_lambda=1.0,
                                 tree_method="hist", eval_metric="mlogloss", random_state=self.random_state,
                                 n_jobs=1, verbosity=0)
        from sklearn.ensemble import GradientBoostingClassifier
        return GradientBoostingClassifier(n_estimators=self.n_estimators, max_depth=min(self.max_depth, 2),
                                          learning_rate=self.learning_rate, random_state=self.random_state)

    def fit(self, samples: Sequence[TransitionSample]) -> "TacticXGBModel":
        self.encoder.fit(samples)
        features = np.array(self.encoder.transform(samples), dtype=float)
        self.classes_ = sorted({sample.next_tactic for sample in samples}, key=TACTICS.index)
        labels = np.array([self.classes_.index(sample.next_tactic) for sample in samples])
        self._model = self._build(len(self.classes_)) if len(self.classes_) > 1 else None
        if self._model is not None:
            self._model.fit(features, labels)
        return self

    def predict_proba(self, sample: TransitionSample) -> Dict[str, float]:
        result = {tactic: 0.0 for tactic in TACTICS}
        if self._model is None:
            if self.classes_:
                result[self.classes_[0]] = 1.0
            return result
        row = np.array([self.encoder.transform_one(sample)], dtype=float)
        probabilities = self._model.predict_proba(row)[0]
        for index, tactic in enumerate(self.classes_):
            result[tactic] = float(probabilities[index])
        return result

    def feature_importance(self, top_n: int = 8) -> List[Dict[str, Any]]:
        """Model Feature Importance (global). NOT a causal explanation of one prediction."""
        if self._model is None or not hasattr(self._model, "feature_importances_"):
            return []
        importances = self._model.feature_importances_
        ranked = sorted(zip(self.encoder.feature_names, importances), key=lambda pair: -pair[1])[:top_n]
        return [{"feature": name, "importance": round(float(value), 4)} for name, value in ranked if value > 0]
