from __future__ import annotations

import re

from core.parsers import MAX_MESSAGE_CHARS, ParsedRecord, ParseOutcome, extract_syslog_entities
from core.timeutils import parse_iso_timestamp

GENERIC_FORMAT = "Generic text log"
_ISO_PREFIX = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def parse_generic_text(text: str) -> ParseOutcome:
    outcome = ParseOutcome()
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = {"message": line.strip()[:MAX_MESSAGE_CHARS], "vendor": "Unknown", "product": "Generic text log"}
        stamp = _ISO_PREFIX.search(line)
        if stamp:
            fields["timestamp"] = parse_iso_timestamp(f"{stamp.group(1)}T{stamp.group(2).replace(',', '.')}")
        fields.update(extract_syslog_entities(line))
        outcome.records.append(ParsedRecord(fields, line))
    return outcome
