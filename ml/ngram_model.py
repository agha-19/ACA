from __future__ import annotations

from collections import defaultdict
from typing import Dict, Sequence, Tuple

from core.mitre_kb import TACTICS
from ml.feature_engineering import TransitionSample

NGRAM_SMOOTHING_K = 0.1


class NGramModel:
    def __init__(self, smoothing_k: float = NGRAM_SMOOTHING_K) -> None:
        self.smoothing_k = smoothing_k
        self.bigrams: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.trigrams: Dict[Tuple[str, str], Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    def fit(self, samples: Sequence[TransitionSample]) -> "NGramModel":
        self.bigrams = defaultdict(lambda: defaultdict(int))
        self.trigrams = defaultdict(lambda: defaultdict(int))
        for sample in samples:
            self.bigrams[sample.history[-1]][sample.next_tactic] += 1
            if len(sample.history) >= 2:
                self.trigrams[(sample.history[-2], sample.history[-1])][sample.next_tactic] += 1
        return self

    def context_used(self, history: Sequence[str]) -> str:
        if len(history) >= 2 and self.trigrams.get((history[-2], history[-1])):
            return "trigram"
        return "bigram" if self.bigrams.get(history[-1]) else "uniform"

    def predict_proba(self, history: Sequence[str]) -> Dict[str, float]:
        mode = self.context_used(history)
        if mode == "uniform":
            return {tactic: 1.0 / len(TACTICS) for tactic in TACTICS}
        row = self.trigrams[(history[-2], history[-1])] if mode == "trigram" else self.bigrams[history[-1]]
        denominator = sum(row.values()) + self.smoothing_k * len(TACTICS)
        return {tactic: (row.get(tactic, 0) + self.smoothing_k) / denominator for tactic in TACTICS}
