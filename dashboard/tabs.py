from __future__ import annotations

from typing import Any, Dict, List, Optional

import dash_bootstrap_components as dbc
from dash import dash_table, dcc, html

from core import mitre_kb
from core.models import AttackScenario, severity_rank
from dashboard import theme, view_models as vm
from dashboard.icons import icon
from dashboard import visualizations as viz
from core.threat_frameworks import FRAMEWORK_PROVENANCE

GRAPH_CONFIG = {"scrollZoom": True, "displaylogo": False}
TABLE_STYLE = dict(
    style_table={"overflowX": "auto"},
    style_header={"backgroundColor": theme.BORDER, "color": theme.TEXT, "fontWeight": "600", "border": "none"},
    style_cell={"backgroundColor": theme.PANEL, "color": theme.TEXT, "border": f"1px solid {theme.BORDER}", "textAlign": "left",
                "padding": "6px 8px", "fontSize": "13px", "maxWidth": "420px", "whiteSpace": "normal", "height": "auto"},
    style_data_conditional=[{"if": {"filter_query": f'{{severity}} = "{level}"', "column_id": "severity"}, "backgroundColor": color,
                             "color": theme.SEVERITY_TEXT[level], "fontWeight": "700"} for level, color in theme.SEVERITY_COLORS.items()])


def _table(rows: List[Dict[str, Any]], page_size: int = 12, filterable: bool = True, table_id: Optional[str] = None) -> dash_table.DataTable:
    columns = [{"name": key.replace("_", " ").title(), "id": key} for key in (rows[0] if rows else {})]
    kwargs = {"id": table_id} if table_id else {}
    return dash_table.DataTable(data=rows, columns=columns, page_size=page_size, sort_action="native",
                                filter_action="native" if filterable else "none", **TABLE_STYLE, **kwargs)


def _panel(title: str, *children: Any, cls: str = "panel") -> html.Div:
    return html.Div(className=cls, children=[html.H5(title, className="panel-title"), *children])


def empty_state(message: str) -> html.Div:
    return html.Div(className="empty-state", children=[html.H5("Nothing to display yet"), html.P(message)])


SHORT_TACTIC = {"Reconnaissance": "Reconnaissance", "Resource Development": "Resource development", "Initial Access": "Initial access",
                "Privilege Escalation": "Privilege escalation", "Defense Evasion": "Defense evasion", "Credential Access": "Credential access",
                "Lateral Movement": "Lateral movement", "Command and Control": "Command and control"}


def render_header(scenario: AttackScenario, prediction: Optional[Dict[str, Any]]) -> html.Div:
    """Case title, key facts and the tactic ribbon (observed stages filled, predicted stages hatched)."""
    worst: Dict[str, str] = {}
    counts: Dict[str, int] = {}
    for step in scenario.chain_steps:
        counts[step.tactic] = counts.get(step.tactic, 0) + 1
        if step.tactic not in worst or severity_rank(step.severity) > severity_rank(worst[step.tactic]):
            worst[step.tactic] = step.severity
    forecast = {p["tactic"]: p for p in (prediction["predictions"][:3] if prediction else [])}
    cells = []
    for index, tactic in enumerate(mitre_kb.TACTICS):
        label = SHORT_TACTIC.get(tactic, tactic)
        if tactic in counts:
            cls, value = f"ribbon-cell hit sev-{worst[tactic].lower()}", f"{counts[tactic]} step{'s' if counts[tactic] > 1 else ''}"
        elif tactic in forecast:
            cls, value = "ribbon-cell forecast", f"{forecast[tactic]['confidence_pct']}% next"
        else:
            cls, value = "ribbon-cell", ""
        cells.append(html.Div(className=cls, style={"--i": index}, children=[html.Span(label), html.Span(value, className="value")]))
    top = prediction["predictions"][0] if prediction and prediction["predictions"] else None
    facts = [html.Span(scenario.severity, className=f"chip sev-{scenario.severity.lower()}"),
             html.Span([html.B(str(len(scenario.chain_steps))), f" steps across {len(set(scenario.tactic_sequence()))} tactics"], className="facts-pill"),
             html.Span(["Source: ", html.B("reconstructed from logs" if scenario.is_log_derived else "curated scenario")], className="facts-pill")]
    if top:
        facts.append(html.Span(["Most likely next tactic: ", html.B(f"{top['tactic']} ({top['confidence_pct']}%)")], className="facts-pill"))
    lede = scenario.metadata.get("summary") or scenario.metadata.get("description") or ""
    return html.Div([html.Div(className="case", children=[html.H1(scenario.scenario_name), html.P(lede, className="lede") if lede else None,
                                                          html.Div(facts, className="facts")]),
                     html.Div(cells, className="ribbon"),
                     html.Div("Observed Attack Progression across MITRE ATT&CK Matrix. Filled stages were observed (colour indicates highest severity). Hatched stages are the ensemble models' predicted next tactics.", className="ribbon-legend")])


# ------------------------------------------------------------------ tabs
def render_graph(scenario: AttackScenario, prediction: Optional[Dict[str, Any]]) -> html.Div:
    graph = vm.build_attack_graph(scenario, prediction)
    width = max(900, 130 * (graph["confirmed_count"] + 2))
    return html.Div([
        html.P("Filled circles are confirmed steps (colour = severity, number = step order). Purple dashed diamonds are AI-predicted next tactics. "
               "Click a node for details; scroll to zoom.", className="hint"),
        html.Div(style={"overflowX": "auto"}, children=[dcc.Graph(id="attack-graph", figure=viz.attack_graph_figure(graph), config=GRAPH_CONFIG,
                                                                 style={"minWidth": f"{width}px", "height": f"{viz.graph_height(graph)}px"})]),
        html.Div(id="node-detail", className="panel", children=[html.Span("Click a node to see its details.", className="hint")])])


def render_timeline(scenario: AttackScenario) -> html.Div:
    rows = vm.timeline_rows(scenario)
    return html.Div([dcc.Graph(figure=viz.timeline_figure(rows), config=GRAPH_CONFIG),
                     _panel("Timeline table (sort and filter any column)", _table(rows, page_size=15))])


def render_frameworks(scenario: AttackScenario, mapping: Dict[str, Any]) -> html.Div:
    summary, rows = mapping["summary"], vm.framework_rows(mapping)
    badges = [html.Div(className="prov", children=[html.Strong(name), html.Span(info["basis"], className="badge-basis"), html.P(info["note"], className="hint")])
              for name, info in FRAMEWORK_PROVENANCE.items()]
    charts = dbc.Row([dbc.Col(dcc.Graph(figure=viz.bar_figure(summary["kill_chain_counts"], "Cyber Kill Chain phases (steps)", theme.INFO)), md=6),
                      dbc.Col(dcc.Graph(figure=viz.bar_figure({k: v for k, v in summary["csf_function_counts"].items()}, "NIST CSF 2.0 functions (steps)", theme.GREEN)), md=6)])

    def refs(table: Dict[str, Dict[str, Any]]) -> html.Div:
        if not table:
            return html.P(summary.get("owasp_note") or "No references.", className="hint")
        return html.Div([html.Span(f"{ident} {info['name']} (steps {', '.join(map(str, info['steps']))})", className="chip-ref") for ident, info in table.items()])

    accordion = dbc.Accordion(start_collapsed=True, always_open=True, children=[
        dbc.AccordionItem(title="MITRE ATT&CK - tactics covered", children=[_table([{"tactic": t, "steps": c} for t, c in summary["mitre_tactic_counts"].items()], filterable=False)]),
        dbc.AccordionItem(title="Lockheed Martin Cyber Kill Chain (step-level)", children=[_table(rows["kill_chain"])]),
        dbc.AccordionItem(title="NIST CSF 2.0 (step-level)", children=[_table(rows["nist_csf"])]),
        dbc.AccordionItem(title="NIST SP 800-53 Rev.5", children=[refs(summary["nist_800_53"]), _table(rows["nist_800_53"])]),
        dbc.AccordionItem(title="ISO/IEC 27001:2022 Annex A", children=[refs(summary["iso_27001"]), _table(rows["iso_27001"])]),
        dbc.AccordionItem(title="OWASP Top 10 (2021) - web-relevant techniques only", children=[refs(summary["owasp"]), _table(rows["owasp"])]),
        dbc.AccordionItem(title="MITRE D3FEND countermeasures", children=[refs(summary["d3fend"]), _table(rows["d3fend"])]),
        dbc.AccordionItem(title="Diamond Model (derived)", children=[_table(rows["diamond"])])])
    recs = html.Ul([html.Li(f"{r['recommendation']}  [{', '.join(r['addresses'])}]") for r in mapping["recommendations"]])
    return html.Div([_panel("What does this attack mean from different security perspectives?", html.Div(className="prov-grid", children=badges)),
                     charts, accordion,
                     _panel("Defensive recommendations", recs, html.P(mapping["recommendation_disclaimer"], className="hint"))])


def _prediction_card(card: Dict[str, Any]) -> html.Div:
    candidates = ", ".join(f"{c['technique_id']} {c['name']}" for c in card["candidates"]) or "n/a"
    return html.Div(className="pred-card", children=[
        html.Div(className="pred-head", children=[html.Span(f"Prediction #{card['rank']}", className="pred-rank"),
                                                   html.Span(f"{card['confidence_pct']}% ({card['band']})", className="pred-conf")]),
        html.H4(card["tactic"]),
        html.P([html.Strong("Candidate techniques for this tactic: "), candidates], className="hint"),
        html.Div(className="score-row", children=[html.Span(f"Markov {card['markov']:.2f}"), html.Span(f"XGBoost {card['xgboost']:.2f}"),
                                                   html.Span(f"N-gram {card['ngram']:.2f}"), html.Span(f"Ensemble {card['ensemble']:.3f}")]),
        html.Details([html.Summary("Reasoning"), html.Ul([html.Li(r) for r in card["reasoning"]])])])


def render_ai(scenario: AttackScenario, prediction: Optional[Dict[str, Any]], error: str) -> html.Div:
    if not prediction:
        return empty_state(f"AI prediction unavailable. {error}")
    meta = prediction["model_metadata"]
    chain = " -> ".join(scenario.tactic_stages())
    blocks: List[Any] = [
        _panel("Current chain", html.P(chain), html.P("The models predict the next ATT&CK TACTIC. Listed techniques are candidates associated with that tactic, "
                                                        "not direct model outputs. Confidence is the ensemble score after temperature calibration on a small synthetic corpus (indicative only).", className="hint")),
        html.Div(className="pred-grid", children=[_prediction_card(c) for c in vm.prediction_cards(prediction)]),
        _panel("Likely next techniques", _table([{"technique": f"{t['technique_id']} {t['name']}", "tactic": t["tactic"], "probability": f"{t['probability'] * 100:.1f}%"}
                                                  for t in prediction.get("technique_predictions", [])], filterable=False),
               html.P("Technique probability = calibrated tactic probability x share of that technique among training scenarios for the tactic.", className="hint")),
        dcc.Graph(figure=viz.prediction_figure(prediction), config=GRAPH_CONFIG)]
    training = meta["training"]
    blocks.append(_panel("Model metadata", html.Ul([
        html.Li(f"Weights: Markov 40% / XGBoost 40% / N-gram 20%; random_state={meta['random_state']}"),
        html.Li(f"XGBoost backend: {meta['xgboost']['backend']}"), html.Li(f"Markov: {meta['markov']['note']} (k={meta['markov']['smoothing_k']})"),
        html.Li(f"N-gram: {meta['ngram']['orders']} (k={meta['ngram']['smoothing_k']})"),
        html.Li(f"Training corpus: {training['scenarios']} curated scenarios, {training['transitions']} transitions - {training['provenance']}"),
        html.Li(meta["determinism"])])))
    if meta.get("model_feature_importance"):
        blocks.append(_panel("Model Feature Importance (global - not an explanation of this individual prediction)",
                             _table([{"feature": f["feature"], "importance": f["importance"]} for f in meta["model_feature_importance"]], filterable=False)))
    validation = (meta.get("validation") or {}).get("grouped_cv")
    if validation:
        metric_rows = [{"model": name, "accuracy": m["accuracy"], "top3_accuracy": m["top3_accuracy"], "macro_precision": m["macro_precision"],
                        "macro_recall": m["macro_recall"], "macro_f1": m["macro_f1"]} for name, m in validation["models"].items()]
        blocks.append(_panel(f"Validation - {validation['method']}", _table(metric_rows, filterable=False),
                             html.P(f"Majority-class baseline accuracy: {validation['majority_class_baseline_accuracy']} on {validation['samples']} held-out transitions. {validation['note']}",
                                    className="hint"),
                             html.P(f"Calibration (temperature {validation['calibration']['temperature']}): expected calibration error "
                                    f"{validation['calibration']['ece_before']} before, {validation['calibration']['ece_after']} after. {validation['calibration']['note']}", className="hint"),
                             dcc.Graph(figure=viz.bar_figure(validation["class_distribution"], "Class distribution of true next tactics", theme.INFO)),
                             dcc.Graph(figure=viz.confusion_figure(validation["models"]["ensemble"]))))
    blocks.append(html.P(prediction["caveat"], className="hint"))
    return html.Div(blocks)


def render_chain(scenario: AttackScenario) -> html.Div:
    cards = []
    for row in vm.chain_detail_rows(scenario):
        tone = row["severity"].lower()
        cards.append(html.Div(className=f"step-card sev-{tone}", children=[
            html.Div(className="step-head", children=[html.Strong(f"Step {row['step']} - {row['technique']}"), html.Span(row["severity"], className=f"sev-badge sev-{tone}")]),
            html.Div(f"{row['tactic']}  |  {row['timestamp']}  |  match confidence {row['match_confidence']:.2f}", className="hint"),
            html.P(row["description"]), html.Div(f"Entities: {row['entities']}  |  source events: {row['source_events']}", className="hint"),
            html.Ul([html.Li(i) for i in row["indicators"]])]))
    return html.Div([html.Div(className="step-grid", children=cards)])


def render_logs(log_summary: Optional[Dict[str, Any]], events: Optional[List[Dict[str, Any]]], unmatched: Optional[List[Dict[str, Any]]] = None) -> html.Div:
    if not log_summary:
        return empty_state("Log analysis appears after you upload a log file or load a bundled sample log from the sidebar. "
                           "Curated scenarios are not derived from logs.")
    stats = [("Detected format", log_summary["detected_format"]), ("Total events", log_summary["total_events"]), ("Matched", log_summary["matched_events"]),
             ("Unmatched", log_summary["unmatched_events"]), ("Classification rate", f"{log_summary['classification_rate']}%"),
             ("Sessions", log_summary["sessions"]), ("Derived scenarios", log_summary["derived_scenarios"]), ("Suspicious events", log_summary["suspicious_events"]),
             ("Benign / unmatched", log_summary["benign_or_unmatched_events"]), ("Skipped records", log_summary["skipped_records"])]
    cards = html.Div(className="cards", children=[html.Div(className="panel", children=[html.Div(k, className="hint"), html.H4(str(v))]) for k, v in stats])
    notes = [html.P(n, className="hint") for n in log_summary.get("notes", []) + log_summary.get("warnings", [])]
    charts = dbc.Row([dbc.Col(dcc.Graph(figure=viz.bar_figure(log_summary["severity_distribution"] or {"none": 0}, "Severity distribution (matched events)", colors=theme.SEVERITY_COLORS)), md=5),
                      dbc.Col(dcc.Graph(figure=viz.bar_figure(log_summary["tactic_distribution"] or {"none": 0}, "Tactic distribution (matched events)", theme.BLUE)), md=7)])
    table = _panel(f"Matched events ({min(len(events or []), 500)} shown; sort and filter)", _table(vm.event_rows(events or []), page_size=12))
    unmatched_panel = _panel(f"Unmatched events for review ({len(unmatched or [])} shown of {log_summary['unmatched_events']}; "
                             f"{log_summary['skipped_records']} malformed records were skipped)", _table(vm.event_rows(unmatched or []), page_size=12))
    return html.Div([cards, *notes, charts, table, unmatched_panel])


# ------------------------------------------------------------------ pages
PDF_SECTIONS = ["Report metadata", "Executive summary", "Incident overview", "Attack chain diagram", "Attack chain table", "Timeline",
                "MITRE ATT&CK analysis", "Framework mapping summary", "AI next-step prediction", "Prediction reasoning",
                "Step-by-step technical analysis", "Indicators", "Severity summary", "Defensive recommendations", "Analyst notes", "Conclusion"]


def _link_card(href: str, title: str, text: str, icon_name: str) -> Any:
    return dcc.Link(className="link-card", href=href, children=[html.H3([icon(icon_name), title]), html.P(text, className="hint")])


def _section(title: str, icon_name: str) -> html.H2:
    return html.H2([icon(icon_name), title], className="section-title")


def render_home(has_chain: bool, log_summary: Optional[Dict[str, Any]]) -> html.Div:
    steps = ["Select curated benchmark or upload logs", "Format auto-detection and event parsing", "Signature matching against MITRE ATT&CK",
             "Session grouping and attack chain reconstruction", "Ensemble AI next-step prediction", "Multi-framework mapping and PDF generation"]
    cards = [("/chain", "Attack chain", "Interactive graph, timeline and a card for every step.", "chain"),
             ("/frameworks", "Frameworks", "ATT&CK, Kill Chain, NIST CSF and 800-53, ISO 27001, OWASP, D3FEND, Diamond Model.", "frameworks"),
             ("/ai", "AI predictions", "Most likely next tactics and techniques, confidence, reasoning and validation.", "prediction"),
             ("/logs", "Log analysis", "Detected format, classification rate, distributions, matched and unmatched events.", "logs"),
             ("/report", "Report", "Add notes and export the professional PDF.", "report")]
    ready = html.P("Your analysis is ready. Open any page below.", className="hint") if has_chain else html.P(
        "No attack chain yet. Choose a scenario or upload logs above." + (" " + " ".join(log_summary.get("notes", [])) if log_summary else ""), className="hint")
    return html.Div([_section("How it works", "home"), html.Ol(className="steps", children=[html.Li(step) for step in steps]),
                     _section("Explore the results", "prediction"), ready, html.Div(className="link-grid", children=[_link_card(*card) for card in cards])])


def render_chain_page(scenario: AttackScenario, prediction: Optional[Dict[str, Any]]) -> html.Div:
    return html.Div([_section("Attack graph", "chain"), render_graph(scenario, prediction),
                     _section("Timeline", "timeline"), render_timeline(scenario),
                     _section("Step details", "logs"), render_chain(scenario)])


def render_report(scenario: AttackScenario) -> html.Div:
    return html.Div([_panel(f"The PDF for {scenario.scenario_id} contains", html.Ol([html.Li(name) for name in PDF_SECTIONS])),
                     html.P("The report is built in memory and downloaded straight to your browser; nothing is saved on the server.", className="hint")])
