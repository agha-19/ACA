from __future__ import annotations

import io
import logging
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle)

from core.errors import ReportGenerationError
from core.models import AttackScenario, severity_rank
from core.threat_frameworks import FRAMEWORK_PROVENANCE
from ml.engine import PredictionResult

LOGGER = logging.getLogger(__name__)
VERSION = "2.0.0"
NAVY, ACCENT, SLATE, LIGHT = colors.HexColor("#0f172a"), colors.HexColor("#2563eb"), colors.HexColor("#475569"), colors.HexColor("#f8fafc")
SEVERITY_COLORS = {"Low": colors.HexColor("#047857"), "Medium": colors.HexColor("#d97706"),
                   "High": colors.HexColor("#c2410c"), "Critical": colors.HexColor("#dc2626")}
CLASSIFICATION = "SOC INTERNAL USE ONLY - CONFIDENTIAL"


def clean(value: Any) -> str:
    return escape(str(value if value is not None else "-")).encode("latin-1", "replace").decode("latin-1")


class ReportGenerator:
    def __init__(self) -> None:
        base = getSampleStyleSheet()
        self.styles = {
            "body": ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=colors.HexColor("#1E293B")),
            "small": ParagraphStyle("small", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=10.5, textColor=SLATE),
            "cell": ParagraphStyle("cell", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=10),
            "cellb": ParagraphStyle("cellb", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white),
            "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=15, textColor=NAVY, spaceBefore=12, spaceAfter=6),
            "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11, textColor=ACCENT, spaceBefore=8, spaceAfter=4),
            "bullet": ParagraphStyle("bullet", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=12.5, leftIndent=12, bulletIndent=2),
            "center": ParagraphStyle("center", parent=base["BodyText"], alignment=TA_CENTER, fontSize=9),
        }

    # ------------------------------------------------------------------ public API
    def generate(self, scenario: AttackScenario, mapping: Dict[str, Any], prediction: Optional[PredictionResult] = None,
                 ingestion: Optional[Dict[str, Any]] = None, analyst_notes: str = "", prediction_error: str = "") -> bytes:
        try:
            buffer = io.BytesIO()
            report_id = f"RPT-{scenario.scenario_id}-{datetime.now(timezone.utc):%Y%m%d%H%M}"
            document = self._document(buffer, scenario, report_id)
            story = self._cover_break() + self._story(scenario, mapping, prediction, ingestion, analyst_notes, report_id, prediction_error)
            document.build(story)
            return buffer.getvalue()
        except ReportGenerationError:
            raise
        except Exception as exc:
            LOGGER.exception("PDF generation failed")
            raise ReportGenerationError("The PDF report could not be generated.", repr(exc)) from exc

    # ------------------------------------------------------------------ page furniture
    def _document(self, buffer: io.BytesIO, scenario: AttackScenario, report_id: str) -> BaseDocTemplate:
        document = BaseDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=22 * mm, bottomMargin=20 * mm,
                                   title=f"SOC Attack Chain Report - {scenario.scenario_name}", author="AI-Powered Cyber Attack Intelligence Platform")
        width, height = A4

        def cover(canvas, _doc):
            canvas.saveState()
            canvas.setFillColor(NAVY)
            canvas.rect(0, height * 0.45, width, height * 0.55, stroke=0, fill=1)
            canvas.setFillColor(ACCENT)
            canvas.rect(0, height * 0.45 - 4, width, 4, stroke=0, fill=1)
            canvas.setFillColor(colors.white)
            canvas.setFont("Helvetica-Bold", 11)
            canvas.drawString(22 * mm, height - 35 * mm, "SECURITY OPERATIONS CENTER")
            canvas.setFont("Helvetica-Bold", 26)
            canvas.drawString(22 * mm, height - 68 * mm, "AI Attack Chain Analyzer")
            canvas.setFont("Helvetica-Bold", 15)
            canvas.setFillColor(colors.HexColor("#38BDF8"))
            canvas.drawString(22 * mm, height - 80 * mm, "Incident Threat Intelligence & Chain Reconstruction Report")
            canvas.setFont("Helvetica", 11)
            canvas.setFillColor(colors.white)
            canvas.drawString(22 * mm, height - 98 * mm, clean(scenario.scenario_name)[:80].replace("&amp;", "&"))
            canvas.setFont("Helvetica", 9)
            canvas.drawString(22 * mm, height - 110 * mm, f"Report ID: {report_id}    Platform v{VERSION}    Classification: {CLASSIFICATION}")
            canvas.setFillColor(NAVY)
            canvas.setFont("Helvetica-Bold", 11)
            canvas.drawString(22 * mm, height * 0.45 - 18 * mm, "Executive Incident Summary:")
            canvas.setFont("Helvetica", 9.5)
            canvas.drawString(22 * mm, height * 0.45 - 28 * mm, "Automated threat intelligence cross-mapping and predictive adversary disruption.")
            canvas.drawString(22 * mm, height * 0.45 - 36 * mm, "Correlated from multi-source security telemetry logs.")
            canvas.setFillColor(SLATE)
            canvas.setFont("Helvetica-Bold", 10)
            canvas.drawString(22 * mm, 38 * mm, CLASSIFICATION)
            canvas.setFont("Helvetica", 8)
            canvas.drawString(22 * mm, 32 * mm, "Generated by AI Attack Chain Analyzer. Distribution restricted to authorized security personnel.")
            canvas.restoreState()

        def body(canvas, doc):
            canvas.saveState()
            canvas.setStrokeColor(ACCENT)
            canvas.setLineWidth(1.2)
            canvas.line(18 * mm, height - 15 * mm, width - 18 * mm, height - 15 * mm)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(NAVY)
            canvas.drawString(18 * mm, height - 12 * mm, "SOC Attack Chain Intelligence Report")
            canvas.setFont("Helvetica", 8)
            canvas.drawRightString(width - 18 * mm, height - 12 * mm, clean(report_id).replace("&amp;", "&"))
            canvas.setFillColor(SLATE)
            canvas.line(18 * mm, 15 * mm, width - 18 * mm, 15 * mm)
            canvas.drawString(18 * mm, 10 * mm, CLASSIFICATION)
            canvas.drawRightString(width - 18 * mm, 10 * mm, f"Page {doc.page - 1}")
            canvas.restoreState()

        frame = Frame(document.leftMargin, document.bottomMargin, document.width, document.height, id="body")
        document.addPageTemplates([PageTemplate(id="cover", frames=[Frame(22 * mm, 50 * mm, width - 44 * mm, height * 0.36, id="c")], onPage=cover),
                                   PageTemplate(id="body", frames=[frame], onPage=body)])
        return document

    def _cover_break(self) -> List[Any]:
        from reportlab.platypus import NextPageTemplate
        return [Spacer(1, 1), NextPageTemplate("body"), PageBreak()]

    # ------------------------------------------------------------------ helpers
    def _p(self, text: Any, style: str = "body") -> Paragraph:
        return Paragraph(clean(text), self.styles[style])

    def _table(self, rows: List[List[Any]], widths: List[float], header: bool = True, zebra: bool = True) -> Table:
        data = []
        for index, row in enumerate(rows):
            style = "cellb" if header and index == 0 else "cell"
            data.append([cell if not isinstance(cell, (str, int, float)) else Paragraph(clean(cell), self.styles[style]) for cell in row])
        table = Table(data, colWidths=widths, repeatRows=1 if header else 0)
        commands = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        if header:
            commands.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
        if zebra:
            commands += [("BACKGROUND", (0, r), (-1, r), LIGHT) for r in range(1 if header else 0, len(rows), 2)]
        table.setStyle(TableStyle(commands))
        return table

    def _severity_cell(self, severity: str) -> Paragraph:
        color = SEVERITY_COLORS.get(severity, SLATE).hexval()[2:]
        return Paragraph(f'<font color="#{color}"><b>{clean(severity)}</b></font>', self.styles["cell"])

    def _bullets(self, items: List[str]) -> List[Paragraph]:
        return [Paragraph(clean(item), self.styles["bullet"], bulletText="-") for item in items]

    @staticmethod
    def _when(step) -> str:
        return step.timestamp.strftime("%Y-%m-%d %H:%M:%S") if step.timestamp else "n/a"

    def _chain_diagram(self, scenario: AttackScenario, predicted: Optional[str]) -> Drawing:
        steps = scenario.chain_steps[:12]
        per_row, box_w, box_h, gap = 4, 100, 42, 18
        rows = (len(steps) + per_row - 1) // per_row + (1 if predicted else 0)
        drawing = Drawing(per_row * (box_w + gap), rows * (box_h + 24) + 6)
        nodes = [(f"{s.step_number}. {s.technique_id}", s.tactic, SEVERITY_COLORS.get(s.severity, SLATE), False) for s in steps]
        if predicted:
            nodes.append(("Predicted", predicted, colors.HexColor("#7C3AED"), True))
        for index, (title, subtitle, color, dashed) in enumerate(nodes):
            row, col = divmod(index, per_row)
            x, y = col * (box_w + gap), drawing.height - (row + 1) * (box_h + 24) + 12
            rect = Rect(x, y, box_w, box_h, fillColor=colors.white if dashed else color, strokeColor=color, strokeWidth=1.4)
            if dashed:
                rect.strokeDashArray = [4, 3]
            drawing.add(rect)
            text_color = color if dashed else colors.white
            drawing.add(String(x + 5, y + box_h - 15, title, fontName="Helvetica-Bold", fontSize=8.5, fillColor=text_color))
            drawing.add(String(x + 5, y + 10, subtitle[:22], fontName="Helvetica", fontSize=7.5, fillColor=text_color))
            if col < per_row - 1 and index < len(nodes) - 1:
                drawing.add(Line(x + box_w, y + box_h / 2, x + box_w + gap - 3, y + box_h / 2, strokeColor=SLATE, strokeWidth=1.2))
                drawing.add(Polygon([x + box_w + gap - 3, y + box_h / 2 + 3, x + box_w + gap, y + box_h / 2, x + box_w + gap - 3, y + box_h / 2 - 3], fillColor=SLATE, strokeColor=SLATE))
        return drawing

    # ------------------------------------------------------------------ story
    def _story(self, scenario, mapping, prediction, ingestion, analyst_notes, report_id, prediction_error) -> List[Any]:
        s = self.styles
        steps = scenario.chain_steps
        timestamps = [step.timestamp for step in steps if step.timestamp]
        duration = (max(timestamps) - min(timestamps)) if len(timestamps) > 1 else None
        top = prediction.predictions[0] if prediction and prediction.predictions else None
        story: List[Any] = []
        add = story.append

        add(self._p("1. Report Metadata", "h1"))
        add(self._table([["Field", "Value"], ["Report ID", report_id], ["Generated (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")],
                         ["Scenario ID", scenario.scenario_id], ["Scenario source", "Log-derived (automatic reconstruction)" if scenario.is_log_derived else "Curated synthetic scenario"],
                         ["Classification", CLASSIFICATION], ["Platform version", VERSION]], [45 * mm, 125 * mm]))

        add(self._p("2. Executive Summary", "h1"))
        span = f" over approximately {self._fmt_duration(duration)}" if duration else ""
        summary = (f"The analysed activity ('{scenario.scenario_name}') reconstructs to a {scenario.severity}-severity attack chain of {len(steps)} steps "
                   f"across {len({st.tactic for st in steps})} ATT&CK tactics{span}, from {steps[0].tactic} to {steps[-1].tactic}. ")
        if top:
            summary += (f"The AI ensemble ranks '{top.tactic}' as the most likely next stage (prediction confidence {top.confidence_pct}%, {top.confidence_band}); "
                        "this is a calibrated but indicative estimate from a small synthetic training corpus, not a certainty. ")
        elif prediction_error:
            summary += f"AI prediction was unavailable: {prediction_error} "
        summary += "Section 14 lists recommended defensive actions; they reduce risk but cannot guarantee the attack would be stopped."
        add(self._p(summary))

        add(self._p("3. Incident / Scenario Overview", "h1"))
        rows = [["Field", "Value"], ["Name", scenario.scenario_name], ["Threat actor", scenario.threat_actor], ["Target sector", scenario.target_sector],
                ["Overall severity", scenario.severity], ["Steps / tactics", f"{len(steps)} / {len({st.tactic for st in steps})}"],
                ["First observed", self._when(steps[0])], ["Last observed", self._when(steps[-1])]]
        if scenario.metadata.get("summary"):
            rows.append(["Summary", scenario.metadata["summary"]])
        if ingestion:
            rows.append(["Log ingestion", f"{ingestion.get('detected_format')} - {ingestion.get('total_events')} events, {ingestion.get('matched_events')} ATT&CK-matched "
                                          f"({ingestion.get('classification_rate')}%)"])
        add(self._table(rows, [45 * mm, 125 * mm]))

        add(KeepTogether([self._p("4. Attack Chain Summary", "h1"), self._chain_diagram(scenario, top.tactic if top else None)]))
        add(self._p("Filled boxes are confirmed steps (colour = project severity). The dashed box is the AI-predicted next tactic.", "small"))

        add(self._p("5. Attack Chain Table", "h1"))
        chain_rows = [["#", "Time (UTC)", "Technique", "Tactic", "Severity", "Host / User"]]
        for st in steps:
            chain_rows.append([st.step_number, self._when(st), f"{st.technique_id} {st.matched_technique}", st.tactic, self._severity_cell(st.severity),
                               " / ".join(v for v in (st.hostname, st.username) if v) or "-"])
        add(self._table(chain_rows, [8 * mm, 30 * mm, 60 * mm, 28 * mm, 15 * mm, 29 * mm]))

        add(self._p("6. Timeline", "h1"))
        timeline = [["Time (UTC)", "Event", "Key indicator"]]
        for st in steps:
            timeline.append([self._when(st), f"Step {st.step_number}: {st.matched_technique}", (st.indicators[1] if len(st.indicators) > 1 else st.indicators[0] if st.indicators else "-")[:110]])
        add(self._table(timeline, [32 * mm, 62 * mm, 76 * mm]))

        add(self._p("7. MITRE ATT&CK Analysis", "h1"))
        tactic_rows = [["Tactic", "Steps", "Techniques"]]
        for tactic, count in mapping["summary"]["mitre_tactic_counts"].items():
            tactic_rows.append([tactic, count, ", ".join(st.technique_id for st in steps if st.tactic == tactic)])
        add(self._table(tactic_rows, [45 * mm, 15 * mm, 110 * mm]))

        add(self._p("8. Framework Mapping Summary", "h1"))
        summary_map = mapping["summary"]
        add(self._table([["Framework", "Basis", "Highlights"],
                         ["MITRE ATT&CK", FRAMEWORK_PROVENANCE["MITRE ATT&CK"]["basis"], f"{len(summary_map['mitre_tactic_counts'])} tactics, {len(steps)} techniques"],
                         ["Cyber Kill Chain", FRAMEWORK_PROVENANCE["Cyber Kill Chain"]["basis"], ", ".join(f"{k} ({v})" for k, v in summary_map["kill_chain_counts"].items() if v)],
                         ["NIST CSF 2.0", FRAMEWORK_PROVENANCE["NIST CSF"]["basis"], ", ".join(f"{k} ({v})" for k, v in summary_map["csf_function_counts"].items() if v)],
                         ["NIST SP 800-53", FRAMEWORK_PROVENANCE["NIST SP 800-53"]["basis"], ", ".join(list(summary_map["nist_800_53"])[:10])],
                         ["ISO/IEC 27001", FRAMEWORK_PROVENANCE["ISO/IEC 27001"]["basis"], ", ".join(list(summary_map["iso_27001"])[:10])],
                         ["OWASP Top 10", FRAMEWORK_PROVENANCE["OWASP Top 10"]["basis"], ", ".join(summary_map["owasp"]) or "Not applicable to this chain"],
                         ["MITRE D3FEND", FRAMEWORK_PROVENANCE["MITRE D3FEND"]["basis"], ", ".join(list(summary_map["d3fend"])[:10])],
                         ["Diamond Model", FRAMEWORK_PROVENANCE["Diamond Model"]["basis"], "Per-step Adversary / Capability / Infrastructure / Victim (see Section 11)"]],
                        [32 * mm, 38 * mm, 100 * mm]))
        add(self._p("Only ATT&CK terminology is official. All other mappings are project-defined guidance and not published crosswalks of the respective organisations.", "small"))

        add(self._p("9. AI Next-Step Prediction", "h1"))
        if prediction and prediction.predictions:
            rows = [["Rank", "Predicted tactic", "Confidence", "Markov", "XGBoost", "N-gram", "Candidate techniques"]]
            for p in prediction.predictions:
                rows.append([p.rank, p.tactic, f"{p.confidence_pct}% ({p.confidence_band})", f"{p.model_scores['markov']:.2f}", f"{p.model_scores['xgboost']:.2f}",
                             f"{p.model_scores['ngram']:.2f}", ", ".join(c["technique_id"] for c in p.candidate_techniques)])
            add(self._table(rows, [10 * mm, 33 * mm, 27 * mm, 15 * mm, 17 * mm, 15 * mm, 53 * mm]))
            meta = prediction.model_metadata
            add(self._p(f"Ensemble weights: Markov 40%, XGBoost 40%, N-gram 20%. XGBoost backend: {meta['xgboost']['backend']}. "
                        f"Training corpus: {meta['training']['scenarios']} curated scenarios, {meta['training']['transitions']} transitions. "
                        "The models predict the next TACTIC; listed techniques are candidates associated with that tactic. " + prediction.caveat, "small"))
            validation = (meta.get("validation") or {}).get("grouped_cv")
            if validation:
                ens = validation["models"]["ensemble"]
                add(self._p(f"Validation ({validation['method']}): ensemble accuracy {ens['accuracy']}, top-3 {ens['top3_accuracy']}, macro-F1 {ens['macro_f1']}; "
                            f"majority-class baseline {validation['majority_class_baseline_accuracy']}. {validation['note']}", "small"))
            add(self._p("10. Prediction Reasoning", "h1"))
            for p in prediction.predictions[:3]:
                add(KeepTogether([self._p(f"Prediction #{p.rank}: {p.tactic}", "h2")] + self._bullets(p.reasoning)))
        else:
            add(self._p(f"AI prediction unavailable. {prediction_error}".strip()))
            add(self._p("10. Prediction Reasoning", "h1"))
            add(self._p("Not available."))

        add(self._p("11. Step-by-Step Technical Analysis", "h1"))
        for st, mapped in zip(steps, mapping["steps"]):
            refs = f"Kill chain: {mapped['kill_chain']['phase']} | CSF: {', '.join(sorted({c['function'] for c in mapped['nist_csf']}))} | 800-53: {', '.join(c['id'] for c in mapped['nist_800_53'])}"
            diamond = mapped["diamond"]
            add(KeepTogether([self._p(f"Step {st.step_number}: {st.technique_id} - {st.matched_technique} ({st.tactic})", "h2"),
                              self._p(st.description), self._p(f"Severity: {st.severity} | Time: {self._when(st)} | Match confidence: {st.confidence:.2f}", "small"),
                              self._p(refs, "small"),
                              self._p(f"Diamond: adversary={diamond['adversary']}; capability={diamond['capability']}; infrastructure={diamond['infrastructure']}; victim={diamond['victim']}", "small")]))

        add(self._p("12. Indicators", "h1"))
        indicator_rows = [["Step", "Host / IP / User", "Observed indicators"]]
        for st in steps:
            entities = "; ".join(v for v in (st.hostname, st.source_ip, st.destination_ip, st.username) if v) or "-"
            indicator_rows.append([st.step_number, entities, " | ".join(i[:90] for i in st.indicators[:3])])
        add(self._table(indicator_rows, [12 * mm, 50 * mm, 108 * mm]))

        add(self._p("13. Severity Summary", "h1"))
        counts = Counter(st.severity for st in steps)
        add(self._table([["Severity", "Steps"]] + [[level, counts.get(level, 0)] for level in ("Critical", "High", "Medium", "Low")], [40 * mm, 30 * mm]))
        add(self._p("Severity follows documented project heuristics per technique; actual incident risk depends on context. The Estimated Technique Risk Score is project-derived and is not a CVSS score.", "small"))

        add(self._p("14. Defensive and Mitigation Recommendations", "h1"))
        recs = mapping["recommendations"]
        for item in recs:
            add(Paragraph(clean(f"{item['recommendation']} (addresses {', '.join(item['addresses'])})"), self.styles["bullet"], bulletText="-"))
        add(self._p(mapping["recommendation_disclaimer"], "small"))

        add(self._p("15. Analyst Notes", "h1"))
        notes = analyst_notes.strip() if analyst_notes else ""
        add(self._table([[Paragraph(clean(notes) if notes else "<br/><br/><br/><br/>(no analyst notes recorded)", self.styles["cell"])]], [170 * mm], header=False, zebra=False))

        add(self._p("16. Conclusion", "h1"))
        add(self._p(f"The chain progresses from {steps[0].tactic} to {steps[-1].tactic} with a highest severity of {scenario.severity}. "
                    "Prioritise containment of the affected hosts and accounts, verify the evidence behind each step in the source telemetry, and use the recommendations as a starting checklist. "
                    + ("Predicted next stages should guide proactive hunting, not be treated as confirmed attacker behaviour. " if top else "")
                    + "Signature-based classification and session grouping are heuristic and can produce false positives and false negatives."))
        add(Spacer(1, 8))
        add(self._p(f"{CLASSIFICATION}. Synthetic / analytical content generated by automated tooling; validate before acting.", "center"))
        return story

    @staticmethod
    def _fmt_duration(delta) -> str:
        minutes = int(delta.total_seconds() // 60)
        return f"{minutes // 1440} d {minutes % 1440 // 60} h" if minutes >= 1440 else f"{minutes // 60} h {minutes % 60} min"
