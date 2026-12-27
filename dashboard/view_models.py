from __future__ import annotations

from typing import Any, Dict, List, Optional

import networkx as nx

from core import mitre_kb
from core.models import AttackScenario

MAX_PREDICTED_NODES = 3


def timeline_rows(scenario: AttackScenario) -> List[Dict[str, Any]]:
    return [{"step": s.step_number, "timestamp": s.timestamp.strftime("%Y-%m-%d %H:%M:%S") if s.timestamp else "n/a",
             "technique": f"{s.technique_id} {s.matched_technique}", "tactic": s.tactic, "severity": s.severity,
             "host": s.hostname or "-", "user": s.username or "-", "source_ip": s.source_ip or "-"} for s in scenario.chain_steps]


def chain_detail_rows(scenario: AttackScenario) -> List[Dict[str, Any]]:
    rows = []
    for s in scenario.chain_steps:
        rows.append({"step": s.step_number, "technique": f"{s.technique_id} {s.matched_technique}", "tactic": s.tactic,
                     "timestamp": s.timestamp.strftime("%Y-%m-%d %H:%M:%S") if s.timestamp else "n/a", "severity": s.severity,
                     "description": s.description, "indicators": s.indicators, "source_events": len(s.source_event_ids),
                     "entities": ", ".join(v for v in (s.hostname, s.username, s.source_ip, s.destination_ip) if v) or "-",
                     "match_confidence": s.match_confidence if s.match_confidence is not None else s.confidence})
    return rows


def build_attack_graph(scenario: AttackScenario, prediction: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return nodes/edges/lanes for the Plotly attack graph (confirmed + predicted)."""
    graph = nx.DiGraph()
    steps = scenario.chain_steps
    top = prediction["predictions"][:MAX_PREDICTED_NODES] if prediction else []
    used = {step.tactic for step in steps} | {item["tactic"] for item in top}
    lanes = [tactic for tactic in mitre_kb.TACTICS if tactic in used]      # only the lanes that carry something
    lane_of = {tactic: index for index, tactic in enumerate(lanes)}
    for index, step in enumerate(steps):
        graph.add_node(f"S{step.step_number}", kind="confirmed", x=float(index), y=float(lane_of[step.tactic]),
                       label=step.technique_id, tactic=step.tactic, severity=step.severity, step=step.step_number,
                       technique=step.matched_technique, timestamp=step.timestamp.strftime("%Y-%m-%d %H:%M") if step.timestamp else "n/a",
                       entities=", ".join(v for v in (step.hostname, step.username) if v) or "-")
        if index:
            graph.add_edge(f"S{steps[index - 1].step_number}", f"S{step.step_number}", predicted=False)
    if prediction and steps:
        last = f"S{steps[-1].step_number}"
        for item in top:
            node = f"P{item['rank']}"
            candidates = ", ".join(c["technique_id"] for c in item["candidate_techniques"]) or "n/a"
            graph.add_node(node, kind="predicted", x=float(len(steps)) + 0.6, y=float(lane_of[item["tactic"]]),
                           label=f"#{item['rank']}", tactic=item["tactic"], severity="Predicted", step=None,
                           technique=f"candidates: {candidates}", timestamp="future", entities=f"confidence {item['confidence_pct']}% ({item['confidence_band']})")
            graph.add_edge(last, node, predicted=True)
    nodes = [{"id": n, **data} for n, data in graph.nodes(data=True)]
    edges = [{"source": a, "target": b, **data} for a, b, data in graph.edges(data=True)]
    return {"nodes": nodes, "edges": edges, "lanes": lanes, "confirmed_count": len(steps)}


def prediction_cards(prediction: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not prediction:
        return []
    return [{"rank": p["rank"], "tactic": p["tactic"], "confidence_pct": p["confidence_pct"], "band": p["confidence_band"],
             "markov": p["model_scores"]["markov"], "xgboost": p["model_scores"]["xgboost"], "ngram": p["model_scores"]["ngram"],
             "ensemble": p["ensemble_score"], "candidates": p["candidate_techniques"], "reasoning": p["reasoning"]}
            for p in prediction["predictions"]]


def framework_rows(mapping: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Per-framework step-level table rows."""
    rows: Dict[str, List[Dict[str, Any]]] = {k: [] for k in ("kill_chain", "nist_csf", "nist_800_53", "iso_27001", "owasp", "d3fend", "diamond")}
    for item in mapping["steps"]:
        step, technique = item["step_number"], item["mitre_attack"]["technique_id"]
        rows["kill_chain"].append({"step": step, "technique": technique, "phase": item["kill_chain"]["phase"]})
        rows["nist_csf"].append({"step": step, "technique": technique, "functions": ", ".join(sorted({c["function"] for c in item["nist_csf"]})),
                                 "categories": ", ".join(f"{c['category_id']}" for c in item["nist_csf"])})
        for key in ("nist_800_53", "iso_27001", "owasp", "d3fend"):
            rows[key].append({"step": step, "technique": technique, "references": "; ".join(f"{r['id']} {r['name']}" for r in item[key]) or "Not applicable"})
        d = item["diamond"]
        rows["diamond"].append({"step": step, "adversary": d["adversary"], "capability": d["capability"], "infrastructure": d["infrastructure"], "victim": d["victim"]})
    return rows


def summary_cards(scenario: AttackScenario, prediction: Optional[Dict[str, Any]], log_summary: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    top = prediction["predictions"][0] if prediction and prediction["predictions"] else None
    cards = [{"label": "Scenario", "value": scenario.scenario_id, "tone": "info"},
             {"label": "Severity", "value": scenario.severity, "tone": scenario.severity.lower()},
             {"label": "Steps / Tactics", "value": f"{len(scenario.chain_steps)} / {len(set(scenario.tactic_sequence()))}", "tone": "info"},
             {"label": "Next tactic (AI)", "value": f"{top['tactic']} {top['confidence_pct']}%" if top else "n/a", "tone": "ai"},
             {"label": "Source", "value": "Log-derived" if scenario.is_log_derived else "Curated", "tone": "neutral"}]
    if log_summary:
        cards.append({"label": "Log format", "value": str(log_summary["detected_format"]), "tone": "info"})
        cards.append({"label": "Classified", "value": f"{log_summary['matched_events']}/{log_summary['total_events']} ({log_summary['classification_rate']}%)", "tone": "ok"})
    return cards


def event_rows(events: List[Dict[str, Any]], limit: int = 500) -> List[Dict[str, Any]]:
    return [{"event": e["event_uid"], "time": (e["timestamp"] or "n/a").replace("T", " ").replace("Z", ""), "host": e.get("hostname") or "-",
             "user": e.get("username") or "-", "src": e.get("source_ip") or "-", "dst": e.get("destination_ip") or "-",
             "technique": f"{e['technique_id']} {e['technique_name']}" if e.get("technique_id") else "UNMATCHED", "tactic": e.get("tactic") or "-",
             "severity": e["severity"], "message": (e["message"] or "")[:200]} for e in events[:limit]]
