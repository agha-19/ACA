from __future__ import annotations

from typing import Dict, List

import dash_bootstrap_components as dbc
from dash import dcc, html

from dashboard.icons import icon

PAGES = [
    ("/", "Overview", "home"),
    ("/chain", "Attack Chain", "chain"),
    ("/frameworks", "Frameworks", "frameworks"),
    ("/ai", "AI Predictions", "prediction"),
    ("/logs", "Log Analysis", "logs"),
    ("/report", "Export Report", "report"),
]


def nav_links(pathname: str) -> List[dcc.Link]:
    current = pathname or "/"
    return [
        dcc.Link(
            [icon(name), html.Span(label, className="ms-1")],
            href=href,
            className="nav-link active" if href == current else "nav-link",
        )
        for href, label, name in PAGES
    ]


def _field(label: str, control, hint: str = "") -> html.Div:
    return html.Div(
        className="mb-3",
        children=[
            html.Label(label, className="form-label fw-semibold small text-secondary mb-1"),
            control,
            html.Div(hint, className="form-text small text-muted") if hint else None,
        ],
    )


def build_layout(curated_options: List[Dict[str, str]], sample_options: List[Dict[str, str]], max_upload_mb: int) -> html.Div:
    source = html.Div(
        id="source-panel",
        className="card shadow-sm border-0 mb-4",
        children=[
            html.Div(
                className="card-body p-4",
                children=[
                    html.H5([icon("upload"), html.Span("Data Ingestion & Attack Selection", className="ms-2 fw-bold text-dark")], className="mb-2"),
                    html.P("Select a benchmark scenario, upload raw security logs, or load a synthetic sample to analyze.", className="text-muted small mb-3"),
                    html.Div(
                        className="row g-3",
                        children=[
                            html.Div(
                                className="col-md-6 col-lg-3",
                                children=[
                                    _field(
                                        "Curated Scenario",
                                        dcc.Dropdown(
                                            id="curated-select",
                                            options=curated_options,
                                            value=curated_options[0]["value"] if curated_options else None,
                                            clearable=False,
                                            className="form-control-sm",
                                        ),
                                        "25 pre-built attack campaigns",
                                    )
                                ],
                            ),
                            html.Div(
                                className="col-md-6 col-lg-3",
                                children=[
                                    _field(
                                        "Upload Logs",
                                        dcc.Upload(
                                            id="log-upload",
                                            className="upload-dropzone p-2 text-center border rounded",
                                            multiple=True,
                                            children=html.Div([
                                                html.Span([icon("upload"), " Click or drop log files"], className="small text-primary fw-semibold"),
                                            ]),
                                        ),
                                        f"Up to {max_upload_mb} MB (Windows, Syslog, Suricata, CEF, EDR)",
                                    )
                                ],
                            ),
                            html.Div(
                                className="col-md-6 col-lg-3",
                                children=[
                                    _field(
                                        "Sample Log",
                                        dcc.Dropdown(
                                            id="sample-select",
                                            options=sample_options,
                                            placeholder="Choose a sample file...",
                                            className="form-control-sm",
                                        ),
                                        "Pre-loaded raw log samples",
                                    )
                                ],
                            ),
                            html.Div(
                                className="col-md-6 col-lg-3",
                                children=[
                                    _field(
                                        "Active Attack Chain",
                                        dcc.Dropdown(
                                            id="active-scenario",
                                            options=[],
                                            value=None,
                                            clearable=False,
                                            placeholder="Select chain...",
                                            className="form-control-sm",
                                        ),
                                        "Current scenario for analysis",
                                    )
                                ],
                            ),
                        ],
                    ),
                ],
            )
        ],
    )

    report = html.Div(
        id="report-panel",
        className="card shadow-sm border-0 mb-4",
        style={"display": "none"},
        children=[
            html.Div(
                className="card-body p-4",
                children=[
                    html.H5([icon("report"), html.Span("Generate Incident Report", className="ms-2 fw-bold text-dark")], className="mb-2"),
                    html.P("Export the technical analysis, framework cross-references, and ensemble AI predictions into a formal PDF report.", className="text-muted small mb-3"),
                    dcc.Textarea(
                        id="analyst-notes",
                        placeholder="Optional analyst notes and recommendations to include in the final report...",
                        className="form-control mb-3 small",
                        style={"height": "100px"},
                    ),
                    html.Div(
                        className="d-flex align-items-center gap-3",
                        children=[
                            dbc.Button([icon("download"), html.Span(" Export PDF", className="ms-2")], id="export-btn", color="primary", className="btn-sm fw-semibold px-3 py-2"),
                            html.Span(id="export-status", className="text-muted small"),
                        ],
                    ),
                ],
            )
        ],
    )

    return html.Div(
        className="app-wrapper bg-light min-vh-100",
        children=[
            dcc.Location(id="url"),
            dcc.Store(id="analysis-store"),
            dcc.Store(id="bundle-store"),
            dcc.Download(id="download-pdf"),
            html.Div(id="font-sink", style={"display": "none"}),
            html.Header(
                className="navbar navbar-expand-lg navbar-dark bg-dark px-3 py-2 shadow-sm border-bottom border-secondary",
                children=[
                    html.Div(
                        className="container-fluid px-0",
                        children=[
                            html.Div(
                                className="d-flex align-items-center gap-2",
                                children=[
                                    html.Img(src="/assets/logo.svg", width="32", height="32", alt="Logo", className="d-inline-block align-text-top"),
                                    html.Span("AI Attack Chain Analyzer", className="navbar-brand fw-bold mb-0 h1 fs-5 tracking-tight"),
                                ],
                            ),
                            html.Nav(
                                id="nav-links",
                                className="navbar-nav ms-auto mb-2 mb-lg-0 gap-1",
                                children=nav_links("/"),
                            ),
                        ],
                    ),
                ],
            ),
            html.Main(
                className="container-fluid py-4 px-4",
                children=[
                    source,
                    report,
                    html.Div(id="status-area", className="mb-3"),
                    html.Div(id="case-header", className="mb-3"),
                    dcc.Loading(type="default", children=html.Div(id="page-content")),
                ],
            ),
        ],
    )
