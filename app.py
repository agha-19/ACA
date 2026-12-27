from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from config import load_settings
from core.pipeline import AnalysisPipeline


def create_app(pipeline: Optional[AnalysisPipeline] = None):
    import dash
    import dash_bootstrap_components as dbc
    from dashboard.callbacks import register_callbacks, sample_options
    from dashboard.layout import build_layout

    pipeline = pipeline or AnalysisPipeline()
    pipeline.ensure_trained(validate=True)
    app = dash.Dash(__name__, suppress_callback_exceptions=True,
                    title="AI Attack Chain Analyzer", assets_folder=str(Path(__file__).parent / "dashboard" / "assets"))
    app.layout = build_layout(pipeline.curated_options(), sample_options(pipeline), pipeline.settings.max_upload_mb)
    register_callbacks(app, pipeline)
    return app


def main() -> None:
    settings = load_settings()
    logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app(AnalysisPipeline(settings))
    app.run(host=settings.host, port=settings.port, debug=False)


if __name__ == "__main__":
    main()
