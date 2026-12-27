from __future__ import annotations

import base64
import logging
from typing import Any, Dict, List, Optional

import dash_bootstrap_components as dbc
from dash import Input, Output, State, ctx, dcc, html, no_update

from core.errors import FileValidationError, PlatformError
from core.models import AttackScenario
from core.pipeline import MAX_EVENTS_IN_UI, AnalysisPipeline
from dashboard import tabs, view_models as vm
from dashboard.layout import nav_links

LOGGER = logging.getLogger(__name__)
GENERIC_ERROR = "Something went wrong while processing this request. Details were written to the application log."


def sample_options(pipeline: AnalysisPipeline) -> List[Dict[str, str]]:
    root = pipeline.settings.sample_logs_dir
    if not root.exists():
        return []
    return [{"label": f"{path.parent.name} / {path.name}", "value": str(path.relative_to(root))} for path in sorted(root.rglob("*")) if path.is_file()]


def _alert(message: str, color: str = "info") -> dbc.Alert:
    return dbc.Alert(message, color=color, dismissable=True, className="status-alert")


def _decode_upload(contents: str, max_bytes: int) -> bytes:
    try:
        _, encoded = contents.split(",", 1)
    except ValueError as exc:
        raise FileValidationError("The upload could not be read.") from exc
    if len(encoded) * 3 // 4 > max_bytes + 4:
        raise FileValidationError(f"File exceeds the {max_bytes // (1024 * 1024)} MB upload limit.")
    try:
        return base64.b64decode(encoded)
    except ValueError as exc:
        raise FileValidationError("The upload was not valid base64 data.") from exc


def _log_store(pipeline: AnalysisPipeline, files: List[Any]) -> Dict[str, Any]:
    analysis = pipeline.analyze_logs(files)
    summary = analysis.summary()
    return {"mode": "log", "file": summary["file_name"], "log_summary": summary,
            "events": [e.to_dict() for e in analysis.events if e.is_matched][:MAX_EVENTS_IN_UI],
            "unmatched": [e.to_dict() for e in analysis.events if not e.is_matched][:MAX_EVENTS_IN_UI],
            "scenarios": {s.scenario_id: s.to_dict() for s in analysis.scenarios}, "order": [s.scenario_id for s in analysis.scenarios]}


def register_callbacks(app: Any, pipeline: AnalysisPipeline) -> None:
    @app.callback(Output("analysis-store", "data"), Output("active-scenario", "options"), Output("active-scenario", "value"),
                  Output("status-area", "children"),
                  Input("curated-select", "value"), Input("log-upload", "contents"), Input("sample-select", "value"),
                  State("log-upload", "filename"))
    def load_source(curated_id: Optional[str], contents: Optional[List[str]], sample_path: Optional[str], filename: Optional[List[str]]):
        trigger = ctx.triggered_id or "curated-select"
        try:
            if trigger == "log-upload" and contents:
                names = filename or []
                files = [(names[i] if i < len(names) else f"upload{i + 1}.log", _decode_upload(c, pipeline.settings.max_upload_bytes)) for i, c in enumerate(contents)]
                store = _log_store(pipeline, files)
            elif trigger == "sample-select" and sample_path:
                root = pipeline.settings.sample_logs_dir.resolve()
                path = (root / sample_path).resolve()
                if root not in path.parents or not path.is_file():
                    raise FileValidationError("That sample log is not available.")
                store = _log_store(pipeline, [(path.name, path.read_bytes())])
            else:
                scenario = pipeline.get_curated(curated_id or "")
                if scenario is None:
                    return no_update, no_update, no_update, _alert("Choose a scenario to begin.", "secondary")
                store = {"mode": "curated", "file": None, "log_summary": None, "events": [], "scenarios": {scenario.scenario_id: scenario.to_dict()},
                         "order": [scenario.scenario_id]}
        except PlatformError as exc:
            LOGGER.warning("Source rejected: %s", exc.detail)
            return no_update, no_update, no_update, _alert(exc.user_message, "danger")
        except Exception:
            LOGGER.exception("Unexpected error while loading a source")
            return no_update, no_update, no_update, _alert(GENERIC_ERROR, "danger")
        options = [{"label": f"{sid} - {store['scenarios'][sid]['scenario_name']}", "value": sid} for sid in store["order"]]
        if store["mode"] == "log":
            summary = store["log_summary"]
            message = (f"Detected format: {summary['detected_format']} | {summary['total_events']} events, {summary['matched_events']} matched "
                       f"({summary['classification_rate']}%) | {summary['derived_scenarios']} attack chain(s) derived.")
            if not options:
                message += " " + " ".join(summary["notes"])
            color = "success" if options else "warning"
        else:
            message, color = f"Loaded curated scenario {store['order'][0]}.", "info"
        return store, options, (options[0]["value"] if options else None), _alert(message, color)

    @app.callback(Output("bundle-store", "data"), Input("active-scenario", "value"), State("analysis-store", "data"))
    def build_bundle(scenario_id: Optional[str], store: Optional[Dict[str, Any]]):
        if not store or not scenario_id or scenario_id not in store["scenarios"]:
            return None
        try:
            scenario = AttackScenario.from_dict(store["scenarios"][scenario_id])
            bundle = pipeline.analyze_scenario(scenario, store.get("log_summary"), validate=True)
            return {"scenario": scenario.to_dict(), "prediction": bundle.prediction.to_dict() if bundle.prediction else None,
                    "prediction_error": bundle.prediction_error, "mapping": bundle.mapping, "mode": store["mode"]}
        except Exception:
            LOGGER.exception("Bundle build failed")
            return None

    @app.callback(Output("case-header", "children"), Output("page-content", "children"), Output("source-panel", "style"),
                  Output("report-panel", "style"), Output("nav-links", "children"),
                  Input("url", "pathname"), Input("bundle-store", "data"), State("analysis-store", "data"))
    def route(pathname: Optional[str], bundle: Optional[Dict[str, Any]], store: Optional[Dict[str, Any]]):
        path = pathname or "/"
        hidden = {"display": "none"}
        source_style = {} if path == "/" else hidden
        report_style = {} if path == "/report" else hidden
        links = nav_links(path)
        log_summary = store.get("log_summary") if store else None
        scenario = AttackScenario.from_dict(bundle["scenario"]) if bundle else None
        header = tabs.render_header(scenario, bundle["prediction"]) if scenario else []
        if path == "/":
            return header, tabs.render_home(scenario is not None, log_summary), source_style, report_style, links
        if path == "/logs":
            return header, tabs.render_logs(log_summary, store.get("events") if store else None, store.get("unmatched") if store else None), source_style, report_style, links
        if path not in ("/chain", "/frameworks", "/ai", "/report"):
            return [], tabs.empty_state("This page does not exist. Use the menu above."), source_style, report_style, links
        if scenario is None:
            return [], tabs.empty_state("No attack chain is available yet. Go to Home, choose a scenario or upload logs."), source_style, report_style, links
        try:
            prediction, mapping = bundle["prediction"], bundle["mapping"]
            pages = {"/chain": lambda: tabs.render_chain_page(scenario, prediction), "/frameworks": lambda: tabs.render_frameworks(scenario, mapping),
                     "/ai": lambda: tabs.render_ai(scenario, prediction, bundle.get("prediction_error", "")), "/report": lambda: tabs.render_report(scenario)}
            return header, pages[path](), source_style, report_style, links
        except Exception:
            LOGGER.exception("Rendering page %s failed", path)
            return header, tabs.empty_state(GENERIC_ERROR), source_style, report_style, links

    app.clientside_callback(
        """function(size, family, bg, icons) {
            var root = document.documentElement;
            root.style.fontSize = size; document.body.style.fontFamily = family;
            root.setAttribute('data-bg', bg); root.setAttribute('data-icons', icons);
            return '';
        }""",
        Output("font-sink", "children"), Input("font-size", "value"), Input("font-family", "value"),
        Input("bg-choice", "value"), Input("icon-mode", "value"))

    @app.callback(Output("node-detail", "children"), Input("attack-graph", "clickData"), State("bundle-store", "data"), prevent_initial_call=True)
    def show_node_detail(click_data: Optional[Dict[str, Any]], bundle: Optional[Dict[str, Any]]):
        if not click_data or not bundle:
            return no_update
        node_id = click_data["points"][0].get("customdata")
        scenario = AttackScenario.from_dict(bundle["scenario"])
        graph = vm.build_attack_graph(scenario, bundle["prediction"])
        node = next((n for n in graph["nodes"] if n["id"] == node_id), None)
        if node is None:
            return no_update
        return [html.H5(f"{'Predicted' if node['kind'] == 'predicted' else 'Step'} {node['label']} - {node['tactic']}", className="panel-title"),
                html.P(node["technique"]), html.P(f"Severity/Status: {node['severity']} | Time: {node['timestamp']}", className="hint"),
                html.P(node["entities"], className="hint")]

    @app.callback(Output("download-pdf", "data"), Output("export-status", "children"), Input("export-btn", "n_clicks"),
                  State("active-scenario", "value"), State("analysis-store", "data"), State("analyst-notes", "value"), prevent_initial_call=True)
    def export_pdf(n_clicks: Optional[int], scenario_id: Optional[str], store: Optional[Dict[str, Any]], notes: Optional[str]):
        if not store or not scenario_id or scenario_id not in store["scenarios"]:
            return no_update, "Select an attack chain first."
        try:
            scenario = AttackScenario.from_dict(store["scenarios"][scenario_id])
            bundle = pipeline.analyze_scenario(scenario, store.get("log_summary"), validate=True)
            pdf = pipeline.generate_report(bundle, notes or "")
            return dcc.send_bytes(pdf, f"SOC_report_{scenario_id}.pdf"), f"Report generated ({len(pdf) // 1024} KB)."
        except PlatformError as exc:
            LOGGER.error("Report failed: %s", exc.detail)
            return no_update, exc.user_message
        except Exception:
            LOGGER.exception("Unexpected report failure")
            return no_update, GENERIC_ERROR
