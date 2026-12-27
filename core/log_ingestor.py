from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core import mitre_kb
from core.errors import FileValidationError, ParseError
from core.models import IngestionStats, NormalizedEvent
from core.parsers import PARSERS, ParsedRecord, ParseOutcome, detect_format as _detect_format
from core.generic_parser import parse_generic_text
LOGGER = logging.getLogger(__name__)
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
GENERIC_FORMAT = "Generic text log"  # accepted when a file is none of the 7 supported formats
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


@dataclass
class IngestionResult:
    events: List[NormalizedEvent] = field(default_factory=list)
    stats: IngestionStats = field(default_factory=IngestionStats)


def sanitize_filename(name: str) -> str:
    """Strip directories and unsafe characters (path-traversal safe)."""
    base = Path(name.replace("\\", "/")).name or "upload.log"
    cleaned = _SAFE_NAME.sub("_", base).lstrip(".") or "upload.log"
    return cleaned[:120]


class LogIngestionModule:
    def __init__(self, max_bytes: int = DEFAULT_MAX_BYTES, default_year: int = 2026) -> None:
        self.max_bytes = max_bytes
        self.default_year = default_year

    def receive_file(self, filename: str, content: bytes) -> str:
        """Validate the upload and return decoded text."""
        safe_name = sanitize_filename(filename or "")
        if not content or not content.strip():
            raise FileValidationError("The uploaded file is empty.")
        if len(content) > self.max_bytes:
            raise FileValidationError(f"File exceeds the {self.max_bytes // (1024 * 1024)} MB upload limit.")
        # Any file extension is accepted: real logs come with arbitrary names (.log, .txt, .out, none...).
        # Binary files are refused below; text in an unknown layout is read as a generic log.
        if content.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 exports (PowerShell, Event Viewer)
            return content.decode("utf-16", errors="replace")
        if b"\x00" in content[:4096]:
            raise FileValidationError("The file looks binary, not a text log.")
        return content.decode("utf-8-sig", errors="replace")

    def detect_format(self, text: str) -> str:
        return _detect_format(text)

    def parse_events(self, text: str, detected_format: str) -> ParseOutcome:
        parser = PARSERS.get(detected_format, parse_generic_text)
        if detected_format in ("Syslog RFC 3164", "CEF"):
            return parser(text, self.default_year)
        return parser(text)

    def normalize_event(self, record: ParsedRecord, index: int, source_format: str, uid_prefix: str = "EV") -> NormalizedEvent:
        """Convert a partial parser record into the full common schema."""
        fields: Dict[str, Any] = dict(record.fields)
        return NormalizedEvent(
            event_uid=f"{uid_prefix}{index:06d}", timestamp=fields.get("timestamp"), username=fields.get("username"),
            hostname=fields.get("hostname"), source_ip=fields.get("source_ip"),
            destination_ip=fields.get("destination_ip"), source_port=fields.get("source_port"),
            destination_port=fields.get("destination_port"), protocol=fields.get("protocol"),
            event_id=fields.get("event_id"), action=fields.get("action"), message=fields.get("message") or "",
            process_name=fields.get("process_name"), command_line=fields.get("command_line"),
            severity=fields.get("severity") or "Low", vendor=fields.get("vendor"), product=fields.get("product"),
            raw_event=record.raw, source_format=source_format,
        )

    def classify_events_against_knowledge_base(self, events: List[NormalizedEvent]) -> int:
        """Attach ATT&CK matches in place; return number of matched events."""
        matched = 0
        for event in events:
            text = " | ".join(part for part in (event.message, event.process_name, event.command_line) if part)
            match = mitre_kb.classify_text(text, event.event_id)
            if match is None:
                continue
            technique = match.technique
            event.technique_id, event.technique_name = technique.technique_id, technique.name
            event.tactic, event.match_score, event.severity = technique.tactic, match.score, technique.severity
            matched += 1
        return matched

    def ingest(self, filename: str, content: bytes, uid_prefix: str = "EV") -> IngestionResult:
        text = self.receive_file(filename, content)
        detected_format = self.detect_format(text)
        outcome = self.parse_events(text, detected_format)
        if not outcome.records:
            raise ParseError(f"No valid {detected_format} records could be parsed from this file.")
        events = [self.normalize_event(record, index, detected_format, uid_prefix) for index, record in enumerate(outcome.records, start=1)]
        matched = self.classify_events_against_knowledge_base(events)
        stats = IngestionStats(
            detected_format=detected_format, total_events=len(events), matched_events=matched,
            unmatched_events=len(events) - matched, skipped_records=outcome.skipped,
            file_name=sanitize_filename(filename),
        )
        LOGGER.info("Ingested %s: format=%s events=%d matched=%d skipped=%d", stats.file_name,
                    detected_format, stats.total_events, matched, outcome.skipped)
        return IngestionResult(events, stats)
