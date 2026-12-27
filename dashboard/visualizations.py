from __future__ import annotations

from typing import Any, Dict, List

import plotly.graph_objects as go

from dashboard import theme

NODE_SIZE_CONFIRMED, NODE_SIZE_PREDICTED = 42, 38


def _base_layout(fig: go.Figure, title: str = "", height: int = 420) -> go.Figure:
    fig.update_layout(title=dict(text=title, font=dict(size=15, color=theme.TEXT)), height=height, paper_bgcolor=theme.PANEL,
                      plot_bgcolor=theme.PANEL, font=dict(color=theme.TEXT, family=theme.FONT_STACK),
                      margin=dict(l=20, r=20, t=50, b=30), legend=dict(bgcolor="rgba(0,0,0,0)"))
    return fig


def _arrow(fig: go.Figure, source: Dict[str, Any], target: Dict[str, Any], color: str, fraction: float = 0.0) -> None:
    start_x = source["x"] + (target["x"] - source["x"]) * fraction
    start_y = source["y"] + (target["y"] - source["y"]) * fraction
    fig.add_annotation(x=target["x"], y=target["y"], ax=start_x, ay=start_y, xref="x", yref="y", axref="x", ayref="y",
                       showarrow=True, arrowhead=3, arrowsize=1.5, arrowwidth=2.4, arrowcolor=color, standoff=26,
                       startstandoff=0 if fraction else 26, text="")


def graph_height(graph: Dict[str, Any]) -> int:
    """About 120 px per tactic lane so a 42 px node plus its labels never touches the next lane."""
    return max(460, 120 * len(graph["lanes"]) + 170)


def attack_graph_figure(graph: Dict[str, Any]) -> go.Figure:
    fig = go.Figure()
    nodes = {n["id"]: n for n in graph["nodes"]}
    for edge in graph["edges"]:
        source, target = nodes[edge["source"]], nodes[edge["target"]]
        if edge["predicted"]:
            fig.add_trace(go.Scatter(x=[source["x"], target["x"]], y=[source["y"], target["y"]], mode="lines",
                                     line=dict(color=theme.PURPLE, width=2.5, dash="dash"), hoverinfo="skip", showlegend=False))
            _arrow(fig, source, target, theme.PURPLE, fraction=0.78)
        else:
            _arrow(fig, source, target, theme.MUTED)
    confirmed = [n for n in graph["nodes"] if n["kind"] == "confirmed"]
    for severity in ("Critical", "High", "Medium", "Low"):
        group = [n for n in confirmed if n["severity"] == severity]
        if not group:
            continue
        fig.add_trace(go.Scatter(
            x=[n["x"] for n in group], y=[n["y"] for n in group], mode="markers+text", name=f"Confirmed - {severity}",
            text=[str(n["step"]) for n in group], textfont=dict(color=theme.SEVERITY_TEXT[severity], size=15),
            marker=dict(size=NODE_SIZE_CONFIRMED, color=theme.SEVERITY_COLORS[severity], line=dict(color=theme.TEXT, width=2)),
            customdata=[n["id"] for n in group],
            hovertext=[f"<b>Step {n['step']}: {n['label']}</b><br>{n['technique']}<br>Tactic: {n['tactic']}<br>Severity: {n['severity']}<br>Time: {n['timestamp']}<br>{n['entities']}" for n in group],
            hoverinfo="text"))
    fig.add_trace(go.Scatter(x=[n["x"] for n in confirmed], y=[n["y"] - 0.42 for n in confirmed], mode="text", text=[n["label"] for n in confirmed],
                             textfont=dict(size=12, color=theme.TEXT), hoverinfo="skip", showlegend=False))
    predicted = [n for n in graph["nodes"] if n["kind"] == "predicted"]
    if predicted:
        fig.add_trace(go.Scatter(
            x=[n["x"] for n in predicted], y=[n["y"] for n in predicted], mode="markers+text", name="Predicted next tactic (AI)",
            text=[n["label"] for n in predicted], textfont=dict(color=theme.PURPLE, size=13), customdata=[n["id"] for n in predicted],
            marker=dict(size=NODE_SIZE_PREDICTED, symbol="diamond", color="rgba(91,38,85,0.12)", line=dict(color=theme.PURPLE, width=3)),
            hovertext=[f"<b>Predicted {n['label']}: {n['tactic']}</b><br>{n['technique']}<br>{n['entities']}<br><i>Uncalibrated model hint</i>" for n in predicted],
            hoverinfo="text"))
        fig.add_trace(go.Scatter(x=[n["x"] for n in predicted], y=[n["y"] + 0.45 for n in predicted], mode="text", text=[n["tactic"] for n in predicted],
                                 textfont=dict(size=11, color=theme.PURPLE), hoverinfo="skip", showlegend=False))
    lanes = graph["lanes"]
    fig.update_yaxes(tickmode="array", tickvals=list(range(len(lanes))), ticktext=lanes, showgrid=True,
                     gridcolor=theme.BORDER, zeroline=False, range=[len(lanes) - 0.4, -0.7])
    fig.update_xaxes(visible=False, range=[-0.7, graph["confirmed_count"] + 1.3])
    fig.update_layout(legend=dict(orientation="h", y=1.08))
    fig.update_layout(margin=dict(l=150, r=30, t=70, b=30))
    return _base_layout(fig, "Attack graph: confirmed steps (solid) and AI-predicted next tactics (dashed)", height=graph_height(graph))


def timeline_figure(rows: List[Dict[str, Any]]) -> go.Figure:
    fig = go.Figure()
    for severity in ("Critical", "High", "Medium", "Low"):
        group = [r for r in rows if r["severity"] == severity and r["timestamp"] != "n/a"]
        if group:
            fig.add_trace(go.Scatter(x=[r["timestamp"] for r in group], y=[r["tactic"] for r in group], mode="markers+text", name=severity,
                                     text=[r["technique"].split(" ")[0] for r in group], textposition="top center",
                                     marker=dict(size=16, color=theme.SEVERITY_COLORS[severity], line=dict(color=theme.TEXT, width=1)),
                                     hovertext=[f"Step {r['step']}: {r['technique']}<br>{r['timestamp']}<br>host {r['host']} / user {r['user']} / src {r['source_ip']}" for r in group],
                                     hoverinfo="text"))
    return _base_layout(fig, "Attack timeline", height=420)


def bar_figure(values: Dict[str, int], title: str, color: str = theme.INFO, horizontal: bool = True, colors: Dict[str, str] | None = None) -> go.Figure:
    labels = [k for k, v in values.items()]
    numbers = [values[k] for k in labels]
    marker_colors = [colors.get(k, color) for k in labels] if colors else color
    bar = go.Bar(y=labels, x=numbers, orientation="h", marker_color=marker_colors) if horizontal else go.Bar(x=labels, y=numbers, marker_color=marker_colors)
    fig = go.Figure(bar)
    if horizontal:
        fig.update_yaxes(autorange="reversed")
    return _base_layout(fig, title, height=max(260, 34 * len(labels) + 90) if horizontal else 300)


def prediction_figure(prediction: Dict[str, Any]) -> go.Figure:
    fig = go.Figure()
    tactics = [p["tactic"] for p in prediction["predictions"]]
    for model in ("markov", "xgboost", "ngram"):
        fig.add_trace(go.Bar(y=tactics, x=[p["model_contributions"][model] for p in prediction["predictions"]], orientation="h",
                             name=theme.MODEL_LABELS[model], marker_color=theme.MODEL_COLORS[model]))
    fig.update_layout(barmode="stack")
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(title="Weighted contribution to ensemble score")
    return _base_layout(fig, "Model contributions per predicted tactic (ensemble score = sum)", height=360)


def confusion_figure(report: Dict[str, Any]) -> go.Figure:
    labels = report["labels"]
    fig = go.Figure(go.Heatmap(z=report["confusion_matrix"], x=labels, y=labels, colorscale=[[0, theme.PANEL], [1, theme.INFO]], showscale=False,
                               hovertemplate="true %{y}<br>predicted %{x}<br>count %{z}<extra></extra>"))
    fig.update_yaxes(autorange="reversed", title="True next tactic")
    fig.update_xaxes(title="Predicted next tactic", tickangle=-40)
    return _base_layout(fig, "Ensemble confusion matrix (cross-validation)", height=520)
