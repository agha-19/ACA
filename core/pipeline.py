from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from config import Settings, load_settings
from core.attack_chain import AttackChainReconstructor, ReconstructionResult
from core.errors import PlatformError
from core.log_ingestor import LogIngestionModule
from core.models import AttackScenario, NormalizedEvent
from core.scenario_loader import load_curated_scenarios
from core.threat_frameworks import MultiFrameworkMapper
from ml.engine import EnsemblePredictor, PredictionResult
from ml.evaluation import run_full_validation
from reports.pdf_gen import ReportGenerator

LOGGER = logging.getLogger(__name__)
MAX_EVENTS_IN_UI = 1500


@dataclass
class AnalysisBundle:
    scenario: AttackScenario
    prediction: Optional[PredictionResult]
    mapping: Dict[str, Any]
    prediction_error: str = ""
    ingestion: Optional[Dict[str, Any]] = None


@dataclass
class LogAnalysis:
    stats: Dict[str, Any]
    events: List[NormalizedEvent]
    reconstruction: ReconstructionResult

    @property
    def scenarios(self) -> List[AttackScenario]:
        return self.reconstruction.scenarios

    def summary(self) -> Dict[str, Any]:
        matched = [e for e in self.events if e.is_matched]
        return {**self.stats, "sessions": self.reconstruction.total_sessions, "ignored_sessions": self.reconstruction.ignored_sessions,
                "derived_scenarios": len(self.scenarios), "suspicious_events": len(matched),
                "benign_or_unmatched_events": len(self.events) - len(matched),
                "severity_distribution": dict(Counter(e.severity for e in matched)),
                "tactic_distribution": dict(Counter(e.tactic for e in matched).most_common()),
                "notes": list(self.reconstruction.notes)}


class AnalysisPipeline:
    def __init__(self, settings: Optional[Settings] = None, prefer_xgboost: bool = True) -> None:
        self.settings = settings or load_settings()
        self.ingestion = LogIngestionModule(max_bytes=self.settings.max_upload_bytes)
        self.reconstructor = AttackChainReconstructor()
        self.mapper = MultiFrameworkMapper()
        self.reporter = ReportGenerator()
        self.curated = load_curated_scenarios(self.settings.scenarios_dir)
        self.predictor = EnsemblePredictor(random_state=self.settings.random_seed, prefer_xgboost=prefer_xgboost)
        self._trained = False

    def ensure_trained(self, validate: bool = False) -> None:
        if not self._trained:
            self.predictor.train(self.curated)
            self._trained = True
        if validate and self.predictor.validation is None:
            report = run_full_validation(self.curated, self.settings.random_seed, prefer_xgboost=self.predictor.xgb.backend == "xgboost")
            self.predictor.validation = report
            self.predictor.temperature = report["grouped_cv"]["calibration"]["temperature"]

    def get_curated(self, scenario_id: str) -> Optional[AttackScenario]:
        return next((s for s in self.curated if s.scenario_id == scenario_id), None)

    def curated_options(self) -> List[Dict[str, str]]:
        return [{"label": f"{s.scenario_id}  {s.scenario_name}", "value": s.scenario_id} for s in self.curated]

    def analyze_logs(self, files: Sequence[Tuple[str, bytes]]) -> LogAnalysis:
        """One or more uploaded files (each may be a different format) -> merged events -> chains."""
        events: List[NormalizedEvent] = []
        per_file: List[Dict[str, Any]] = []
        for index, (name, content) in enumerate(files, start=1):
            result = self.ingestion.ingest(name, content, uid_prefix=f"F{index}-")
            events += result.events
            per_file.append(result.stats.to_dict())
        total, matched = len(events), sum(1 for e in events if e.is_matched)
        stats = {"detected_format": ", ".join(dict.fromkeys(f["detected_format"] for f in per_file)), "files": per_file,
                 "file_name": ", ".join(f["file_name"] for f in per_file), "total_events": total, "matched_events": matched,
                 "unmatched_events": total - matched, "skipped_records": sum(f["skipped_records"] for f in per_file),
                 "classification_rate": round(100.0 * matched / total, 1) if total else 0.0}
        return LogAnalysis(stats, events, self.reconstructor.reconstruct(events, stats["file_name"]))

    def analyze_log(self, filename: str, content: bytes) -> LogAnalysis:
        return self.analyze_logs([(filename, content)])

    def analyze_scenario(self, scenario: AttackScenario, ingestion: Optional[Dict[str, Any]] = None, validate: bool = False) -> AnalysisBundle:
        prediction, error = None, ""
        try:
            self.ensure_trained(validate=validate)
            prediction = self.predictor.predict_next_step(scenario)
        except PlatformError as exc:
            error = exc.user_message
            LOGGER.error("Prediction failed: %s", exc.detail)
        return AnalysisBundle(scenario, prediction, self.mapper.map_scenario(scenario), error, ingestion)

    def generate_report(self, bundle: AnalysisBundle, analyst_notes: str = "") -> bytes:
        return self.reporter.generate(bundle.scenario, bundle.mapping, bundle.prediction, bundle.ingestion, analyst_notes, bundle.prediction_error)
