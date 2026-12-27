from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

from core.errors import ScenarioSchemaError
from core.timeutils import format_iso, parse_iso_timestamp

SEVERITY_LEVELS = ("Low", "Medium", "High", "Critical")
RAW_EVENT_PREVIEW_CHARS = 400


def severity_rank(severity: str) -> int:
    try:
        return SEVERITY_LEVELS.index(severity)
    except ValueError:
        return 0


def highest_severity(severities: Iterable[str]) -> str:
    ranked = sorted(severities, key=severity_rank)
    return ranked[-1] if ranked else "Low"


@dataclass
class NormalizedEvent:
    """One security event in the common schema (every field may be missing)."""

    event_uid: str
    timestamp: Optional[datetime] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    event_id: Optional[str] = None
    action: Optional[str] = None
    message: str = ""
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    severity: str = "Low"
    vendor: Optional[str] = None
    product: Optional[str] = None
    raw_event: str = ""
    source_format: str = ""
    # Filled in by ATT&CK classification; None means UNMATCHED.
    technique_id: Optional[str] = None
    technique_name: Optional[str] = None
    tactic: Optional[str] = None
    match_score: float = 0.0

    @property
    def is_matched(self) -> bool:
        return self.technique_id is not None

    def to_dict(self, include_raw: bool = False) -> Dict[str, Any]:
        data = {
            "event_uid": self.event_uid, "timestamp": format_iso(self.timestamp),
            "username": self.username, "hostname": self.hostname,
            "source_ip": self.source_ip, "destination_ip": self.destination_ip,
            "source_port": self.source_port, "destination_port": self.destination_port,
            "protocol": self.protocol, "event_id": self.event_id, "action": self.action,
            "message": self.message, "process_name": self.process_name,
            "command_line": self.command_line, "severity": self.severity,
            "vendor": self.vendor, "product": self.product,
            "source_format": self.source_format, "technique_id": self.technique_id,
            "technique_name": self.technique_name, "tactic": self.tactic,
            "match_score": round(self.match_score, 3),
        }
        data["raw_event"] = self.raw_event if include_raw else self.raw_event[:RAW_EVENT_PREVIEW_CHARS]
        return data


@dataclass
class AttackStep:
    """One recognised stage of an attack chain."""

    step_number: int
    matched_technique: str
    technique_id: str
    tactic: str
    description: str
    timestamp: Optional[datetime] = None
    severity: str = "Medium"
    indicators: List[str] = field(default_factory=list)
    confidence: float = 1.0
    source_event_ids: List[str] = field(default_factory=list)
    # Log-derived scenarios only:
    hostname: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    match_confidence: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_number": self.step_number, "matched_technique": self.matched_technique,
            "technique_id": self.technique_id, "tactic": self.tactic,
            "description": self.description, "timestamp": format_iso(self.timestamp),
            "severity": self.severity, "indicators": list(self.indicators),
            "confidence": self.confidence, "source_event_ids": list(self.source_event_ids),
            "hostname": self.hostname, "username": self.username,
            "source_ip": self.source_ip, "destination_ip": self.destination_ip,
            "match_confidence": self.match_confidence,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackStep":
        try:
            return cls(
                step_number=int(data["step_number"]), matched_technique=str(data["matched_technique"]),
                technique_id=str(data["technique_id"]), tactic=str(data["tactic"]),
                description=str(data.get("description", "")),
                timestamp=parse_iso_timestamp(data.get("timestamp")),
                severity=str(data.get("severity", "Medium")),
                indicators=list(data.get("indicators", [])),
                confidence=float(data.get("confidence", 1.0)),
                source_event_ids=list(data.get("source_event_ids", [])),
                hostname=data.get("hostname"), username=data.get("username"),
                source_ip=data.get("source_ip"), destination_ip=data.get("destination_ip"),
                match_confidence=data.get("match_confidence"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ScenarioSchemaError("A scenario step is missing required fields.", repr(exc)) from exc


@dataclass
class AttackScenario:
    """An ordered attack chain: composition of AttackStep objects."""

    scenario_id: str
    scenario_name: str
    threat_actor: str
    target_sector: str
    severity: str
    is_log_derived: bool
    chain_steps: List[AttackStep] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def tactic_sequence(self) -> List[str]:
        return [step.tactic for step in self.chain_steps]

    def tactic_stages(self) -> List[str]:
        """Tactic sequence with consecutive duplicates collapsed."""
        stages: List[str] = []
        for tactic in self.tactic_sequence():
            if not stages or stages[-1] != tactic:
                stages.append(tactic)
        return stages

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id, "scenario_name": self.scenario_name,
            "threat_actor": self.threat_actor, "target_sector": self.target_sector,
            "severity": self.severity, "is_log_derived": self.is_log_derived,
            "chain_steps": [step.to_dict() for step in self.chain_steps],
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackScenario":
        required = ("scenario_id", "scenario_name", "threat_actor", "target_sector",
                    "severity", "is_log_derived", "chain_steps")
        if not isinstance(data, dict):
            raise ScenarioSchemaError("Scenario document must be a JSON object.")
        missing = [key for key in required if key not in data]
        if missing:
            raise ScenarioSchemaError(f"Scenario is missing fields: {', '.join(missing)}.")
        if data["severity"] not in SEVERITY_LEVELS:
            raise ScenarioSchemaError(f"Invalid severity '{data['severity']}'.")
        steps = [AttackStep.from_dict(item) for item in data["chain_steps"]]
        return cls(
            scenario_id=str(data["scenario_id"]), scenario_name=str(data["scenario_name"]),
            threat_actor=str(data["threat_actor"]), target_sector=str(data["target_sector"]),
            severity=str(data["severity"]), is_log_derived=bool(data["is_log_derived"]),
            chain_steps=steps, metadata=dict(data.get("metadata", {})),
        )


@dataclass
class IngestionStats:
    """Counts reported after a log file is ingested."""

    detected_format: str = "Unknown"
    total_events: int = 0
    matched_events: int = 0
    unmatched_events: int = 0
    skipped_records: int = 0
    file_name: str = ""

    @property
    def classification_rate(self) -> float:
        return round(100.0 * self.matched_events / self.total_events, 1) if self.total_events else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected_format": self.detected_format, "total_events": self.total_events,
            "matched_events": self.matched_events, "unmatched_events": self.unmatched_events,
            "skipped_records": self.skipped_records, "classification_rate": self.classification_rate,
            "file_name": self.file_name,
        }
