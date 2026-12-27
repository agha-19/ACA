from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

_ISO_OFFSET_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def to_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def parse_iso_timestamp(text: Optional[str]) -> Optional[datetime]:
    """Parse ISO-8601 variants (``Z``, ``+0000``, fractional seconds)."""
    if not text:
        return None
    candidate = text.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    candidate = _ISO_OFFSET_NO_COLON.sub(r"\1:\2", candidate) if re.search(r"T.*[+-]\d{4}$", candidate) else candidate
    candidate = re.sub(r"\.(\d{6})\d+", r".\1", candidate)
    try:
        return to_utc(datetime.fromisoformat(candidate))
    except ValueError:
        return None


def parse_epoch(value: object) -> Optional[datetime]:
    """Parse epoch seconds or milliseconds."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if number > 1e11:
        number /= 1000.0
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def parse_syslog_3164_timestamp(text: str, default_year: int) -> Optional[datetime]:
    """Parse ``Aug  1 10:12:03`` (no year, no zone) using ``default_year``."""
    match = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})", text.strip())
    if not match or match.group(1) not in _MONTHS:
        return None
    month, day, hour, minute, second = _MONTHS[match.group(1)], *map(int, match.groups()[1:])
    try:
        return datetime(default_year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


def format_iso(moment: Optional[datetime]) -> Optional[str]:
    return to_utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None
