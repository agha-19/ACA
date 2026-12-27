from __future__ import annotations

import json
from pathlib import Path
from typing import List

from core.errors import ScenarioSchemaError
from core.models import AttackScenario


def load_scenario_file(path: Path) -> AttackScenario:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScenarioSchemaError(f"Scenario file {path.name} is not valid JSON.", repr(exc)) from exc
    try:
        scenario = AttackScenario.from_dict(document)
    except ScenarioSchemaError as exc:
        raise ScenarioSchemaError(f"{path.name}: {exc.user_message}", exc.detail) from exc
    if not scenario.chain_steps:
        raise ScenarioSchemaError(f"{path.name}: scenario has no chain steps.")
    return scenario


def load_curated_scenarios(directory: Path) -> List[AttackScenario]:
    files = sorted(Path(directory).glob("*.json"))
    if not files:
        raise ScenarioSchemaError(f"No scenario files found in {directory}.")
    return [load_scenario_file(path) for path in files]
