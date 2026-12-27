
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from core import mitre_kb
from core.models import AttackScenario, AttackStep, NormalizedEvent, highest_severity

HOST_KEY_FORMATS = {"Windows Event XML", "Syslog RFC 3164", "Syslog RFC 5424", "EDR JSON"}
GENERIC_USERNAMES = {"system", "local service", "network service", "anonymous logon", "-", "nobody", "daemon", "unknown"}
MAX_INDICATORS = 5
MAX_SOURCE_IDS = 60
INDICATOR_CHARS = 140
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass
class ReconstructionResult:
    scenarios: List[AttackScenario] = field(default_factory=list)
    total_sessions: int = 0
    ignored_sessions: int = 0
    notes: List[str] = field(default_factory=list)


class _UnionFind:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, first: int, second: int) -> None:
        root_first, root_second = self.find(first), self.find(second)
        if root_first != root_second:
            self.parent[max(root_first, root_second)] = min(root_first, root_second)


class AttackChainReconstructor:
    def __init__(self, session_gap: timedelta = timedelta(hours=24), min_steps: int = 3,
                 min_tactics: int = 2, max_steps: int = 30) -> None:
        self.session_gap = session_gap
        self.min_steps = min_steps
        self.min_tactics = min_tactics
        self.max_steps = max_steps

    # ------------------------------------------------------------------ grouping
    def group_events_by_session(self, events: Sequence[NormalizedEvent]) -> List[List[NormalizedEvent]]:
        matched = [event for event in events if event.is_matched]
        ordered = sorted(enumerate(matched), key=lambda pair: (pair[1].timestamp or _EPOCH, pair[0]))
        ordered_events = [event for _, event in ordered]
        union_find = _UnionFind(len(ordered_events))
        last_seen: Dict[Tuple[str, str], Tuple[int, Optional[datetime]]] = {}
        for index, event in enumerate(ordered_events):
            for key in self._session_keys(event):
                previous = last_seen.get(key)
                if previous and self._within_gap(previous[1], event.timestamp):
                    union_find.union(previous[0], index)
                last_seen[key] = (index, event.timestamp)
        sessions: Dict[int, List[NormalizedEvent]] = {}
        for index, event in enumerate(ordered_events):
            sessions.setdefault(union_find.find(index), []).append(event)
        return list(sessions.values())

    @staticmethod
    def _session_keys(event: NormalizedEvent) -> List[Tuple[str, str]]:
        keys: List[Tuple[str, str]] = []
        user = (event.username or "").strip().lower()
        if user and user not in GENERIC_USERNAMES and not user.endswith("$"):
            keys.append(("user", user))
        for address in (event.source_ip, event.destination_ip):
            if address:
                keys.append(("ip", address))
        if event.source_ip and event.source_ip.count(".") == 3:
            keys.append(("subnet", event.source_ip.rsplit(".", 1)[0]))
        if event.hostname and event.source_format in HOST_KEY_FORMATS:
            keys.append(("host", event.hostname.lower()))
        return keys or [("global", "unattributed")]

    def _within_gap(self, earlier: Optional[datetime], later: Optional[datetime]) -> bool:
        if earlier is None or later is None:
            return True
        return abs(later - earlier) <= self.session_gap

    # ------------------------------------------------------------------ sequencing
    def build_time_sequence(self, session_events: Sequence[NormalizedEvent]) -> List[AttackStep]:
        ordered = sorted(enumerate(session_events), key=lambda pair: (pair[1].timestamp or _EPOCH, pair[0]))
        groups: List[List[NormalizedEvent]] = []
        for _, event in ordered:
            if groups and self._same_step(groups[-1][-1], event):
                groups[-1].append(event)
            else:
                groups.append([event])
        merged: Dict[Tuple[str, str], List[NormalizedEvent]] = {}
        order: List[Tuple[str, str]] = []
        for group in groups:
            key = (group[0].technique_id or "", (group[0].hostname or "").lower())
            if key in merged:
                merged[key].extend(group)
            else:
                merged[key] = list(group)
                order.append(key)
        steps = [self._make_step(number, merged[key]) for number, key in enumerate(order, start=1)]
        return steps[: self.max_steps]

    @staticmethod
    def _same_step(previous: NormalizedEvent, current: NormalizedEvent) -> bool:
        return previous.technique_id == current.technique_id and (previous.hostname or "") == (current.hostname or "")

    def _make_step(self, number: int, group: List[NormalizedEvent]) -> AttackStep:
        technique = mitre_kb.get_technique(group[0].technique_id or "")
        scores = [event.match_score for event in group]
        mean_score = round(sum(scores) / len(scores), 3)
        return AttackStep(
            step_number=number, matched_technique=group[0].technique_name or "", technique_id=group[0].technique_id or "",
            tactic=group[0].tactic or "", description=technique.description if technique else "",
            timestamp=group[0].timestamp, severity=technique.severity if technique else "Medium",
            indicators=self._indicators(group), confidence=mean_score,
            source_event_ids=[event.event_uid for event in group][:MAX_SOURCE_IDS],
            hostname=self._most_common(event.hostname for event in group),
            username=self._most_common(event.username for event in group),
            source_ip=self._most_common(event.source_ip for event in group),
            destination_ip=self._most_common(event.destination_ip for event in group),
            match_confidence=mean_score,
        )

    @staticmethod
    def _most_common(values) -> Optional[str]:
        counts = Counter(value for value in values if value)
        return counts.most_common(1)[0][0] if counts else None

    @staticmethod
    def _indicators(group: List[NormalizedEvent]) -> List[str]:
        indicators = [f"{len(group)} matching event(s)"]
        seen = set()
        for event in group:
            snippet = (event.command_line or event.message or "")[:INDICATOR_CHARS]
            if snippet and snippet not in seen:
                seen.add(snippet)
                indicators.append(snippet)
            if len(indicators) > MAX_INDICATORS:
                break
        return indicators

    # ------------------------------------------------------------------ scenarios
    def create_attack_scenario(self, steps: List[AttackStep], session_events: Sequence[NormalizedEvent],
                               index: int, source_name: str = "") -> AttackScenario:
        primary = steps[0].hostname or steps[0].source_ip or "unknown entity"
        timestamps = [event.timestamp for event in session_events if event.timestamp]
        span = int((max(timestamps) - min(timestamps)).total_seconds()) if timestamps else 0
        return AttackScenario(
            scenario_id=f"LOG-{index:03d}",
            scenario_name=f"Log-derived chain {index}: {steps[0].tactic} to {steps[-1].tactic} ({primary})",
            threat_actor="Unknown (log-derived)", target_sector="Unknown",
            severity=highest_severity(step.severity for step in steps), is_log_derived=True, chain_steps=steps,
            metadata={
                "source_file": source_name, "events_in_session": len(session_events), "time_span_seconds": span,
                "actor_type": "unknown", "grouping_strategy": "user/IP/host linkage within time gap (heuristic)",
                "description": "Derived automatically from uploaded logs. Attribution and sector are unknown.",
            },
        )

    def reconstruct(self, events: Sequence[NormalizedEvent], source_name: str = "") -> ReconstructionResult:
        result = ReconstructionResult()
        sessions = self.group_events_by_session(events)
        result.total_sessions = len(sessions)
        sessions.sort(key=lambda session: (session[0].timestamp or _EPOCH, session[0].event_uid))
        for session in sessions:
            steps = self.build_time_sequence(session)
            if len(steps) < self.min_steps or len({step.tactic for step in steps}) < self.min_tactics:
                result.ignored_sessions += 1
                continue
            result.scenarios.append(self.create_attack_scenario(steps, session, len(result.scenarios) + 1, source_name))
        if not result.scenarios:
            result.notes.append(
                f"No session contained at least {self.min_steps} distinct steps across {self.min_tactics} tactics; "
                "no attack chain was derived.")
        return result
