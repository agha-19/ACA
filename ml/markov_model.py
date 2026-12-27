from __future__ import annotations

from collections import defaultdict
from typing import Dict, Sequence

from core.mitre_kb import TACTICS
from ml.feature_engineering import TransitionSample

SMOOTHING_K = 0.3
PRIOR_PSEUDO_COUNT = 0.5

CANONICAL_TRANSITIONS: Dict[str, Sequence[str]] = {
    "Reconnaissance": ("Resource Development", "Initial Access"),
    "Resource Development": ("Initial Access",),
    "Initial Access": ("Execution", "Persistence", "Discovery"),
    "Execution": ("Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery"),
    "Persistence": ("Privilege Escalation", "Credential Access", "Defense Evasion", "Discovery"),
    "Privilege Escalation": ("Credential Access", "Defense Evasion", "Discovery"),
    "Defense Evasion": ("Credential Access", "Discovery"),
    "Credential Access": ("Discovery", "Lateral Movement"),
    "Discovery": ("Lateral Movement", "Collection", "Credential Access"),
    "Lateral Movement": ("Collection", "Discovery", "Credential Access"),
    "Collection": ("Command and Control", "Exfiltration"),
    "Command and Control": ("Exfiltration", "Collection", "Lateral Movement"),
    "Exfiltration": ("Impact", "Defense Evasion"),
    "Impact": (),
}


class MarkovChainModel:
    def __init__(self, smoothing_k: float = SMOOTHING_K, use_domain_prior: bool = True) -> None:
        self.smoothing_k = smoothing_k
        self.use_domain_prior = use_domain_prior
        self.counts: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self.observed: Dict[str, int] = defaultdict(int)

    def fit(self, samples: Sequence[TransitionSample]) -> "MarkovChainModel":
        self.counts = defaultdict(lambda: defaultdict(float))
        self.observed = defaultdict(int)
        for sample in samples:
            self.counts[sample.current_tactic][sample.next_tactic] += 1.0
            self.observed[sample.current_tactic] += 1
        if self.use_domain_prior:
            for current, successors in CANONICAL_TRANSITIONS.items():
                for successor in successors:
                    self.counts[current][successor] += PRIOR_PSEUDO_COUNT
        return self

    def predict_proba(self, current_tactic: str) -> Dict[str, float]:
        row = self.counts.get(current_tactic, {})
        total = sum(row.values())
        denominator = total + self.smoothing_k * len(TACTICS)
        return {tactic: (row.get(tactic, 0.0) + self.smoothing_k) / denominator for tactic in TACTICS}

    def observed_transitions(self, current_tactic: str, next_tactic: str) -> Dict[str, int]:
        """Raw corpus counts (without prior) for explanations."""
        row = self.counts.get(current_tactic, {})
        prior = PRIOR_PSEUDO_COUNT if self.use_domain_prior and next_tactic in CANONICAL_TRANSITIONS.get(current_tactic, ()) else 0.0
        return {"to_next": int(round(row.get(next_tactic, 0.0) - prior)), "from_current": self.observed.get(current_tactic, 0)}
