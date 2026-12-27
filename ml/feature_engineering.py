from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

from core import mitre_kb
from core.models import AttackScenario, severity_rank

TACTICS: Tuple[str, ...] = mitre_kb.TACTICS
ACTOR_TYPES: Tuple[str, ...] = ("nation-state", "criminal", "insider", "hacktivist", "unknown")
MAX_HISTORY = 2


@dataclass(frozen=True)
class Stage:
    tactic: str
    technique_id: str
    severity: str


@dataclass(frozen=True)
class TransitionSample:
    scenario_id: str
    history: Tuple[str, ...]          # tactic stages up to and including the current one
    current_technique: str
    current_severity: str
    stage_index: int
    sector: str
    actor_type: str
    next_tactic: str
    provenance: str                   # "curated" or "log-derived"

    @property
    def current_tactic(self) -> str:
        return self.history[-1]


def scenario_stages(scenario: AttackScenario) -> List[Stage]:
    """Collapse consecutive steps of the same tactic into one stage."""
    stages: List[Stage] = []
    for step in scenario.chain_steps:
        if stages and stages[-1].tactic == step.tactic:
            previous = stages[-1]
            worst = max(previous.severity, step.severity, key=severity_rank)
            stages[-1] = Stage(previous.tactic, step.technique_id, worst)
        else:
            stages.append(Stage(step.tactic, step.technique_id, step.severity))
    return stages


def actor_type_of(scenario: AttackScenario) -> str:
    value = str(scenario.metadata.get("actor_type", "unknown"))
    return value if value in ACTOR_TYPES else "unknown"


def sample_from_stages(scenario: AttackScenario, stages: Sequence[Stage], index: int, next_tactic: str = "") -> TransitionSample:
    return TransitionSample(
        scenario_id=scenario.scenario_id, history=tuple(stage.tactic for stage in stages[: index + 1]),
        current_technique=stages[index].technique_id, current_severity=stages[index].severity, stage_index=index,
        sector=scenario.target_sector, actor_type=actor_type_of(scenario), next_tactic=next_tactic,
        provenance="log-derived" if scenario.is_log_derived else "curated")


def build_transition_samples(scenarios: Sequence[AttackScenario], include_log_derived: bool = False) -> List[TransitionSample]:
    """Every adjacent stage pair becomes one training example.

    Log-derived scenarios are excluded by default so an analysed incident can
    never contaminate training/evaluation (see docs/AI_PREDICTION_GUIDE.md).
    """
    samples: List[TransitionSample] = []
    for scenario in scenarios:
        if scenario.is_log_derived and not include_log_derived:
            continue
        stages = scenario_stages(scenario)
        for index in range(len(stages) - 1):
            samples.append(sample_from_stages(scenario, stages, index, stages[index + 1].tactic))
    return samples


class FeatureEncoder:
    """Deterministic one-hot + ordinal encoder with fixed vocabularies."""

    def __init__(self) -> None:
        self.sectors: List[str] = []
        self.feature_names: List[str] = []

    def fit(self, samples: Sequence[TransitionSample]) -> "FeatureEncoder":
        self.sectors = sorted({sample.sector for sample in samples})
        names = [f"current_tactic={t}" for t in TACTICS] + [f"previous_tactic={t}" for t in TACTICS] + ["previous_tactic=none"]
        names += ["tactic_position", "position_delta_from_previous", "stage_index", "stages_observed", "severity_rank", "technique_risk_score"]
        names += [f"actor_type={a}" for a in ACTOR_TYPES] + [f"sector={s}" for s in self.sectors]
        self.feature_names = names
        return self

    def transform_one(self, sample: TransitionSample) -> List[float]:
        current = sample.history[-1]
        previous = sample.history[-2] if len(sample.history) > 1 else None
        row = [1.0 if current == t else 0.0 for t in TACTICS]
        row += [1.0 if previous == t else 0.0 for t in TACTICS] + [1.0 if previous is None else 0.0]
        position = float(mitre_kb.TACTIC_ORDER.get(current, 0))
        previous_position = float(mitre_kb.TACTIC_ORDER.get(previous, position)) if previous else position
        technique = mitre_kb.get_technique(sample.current_technique)
        row += [position, position - previous_position, float(sample.stage_index), float(len(sample.history)),
                float(severity_rank(sample.current_severity)), float(technique.estimated_risk_score if technique else 5)]
        row += [1.0 if sample.actor_type == a else 0.0 for a in ACTOR_TYPES]
        row += [1.0 if sample.sector == s else 0.0 for s in self.sectors]
        return row

    def transform(self, samples: Sequence[TransitionSample]) -> List[List[float]]:
        return [self.transform_one(sample) for sample in samples]
