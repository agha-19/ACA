from __future__ import annotations

# Core surfaces & typography (Clean Corporate Light Mode)
PAGE = "#f8f9fa"       # Bootstrap bg-light / clean light canvas
CARD = "#ffffff"       # Pure white cards
INK = "#212529"        # Standard dark charcoal text (Bootstrap text-dark)
MUTED = "#6c757d"      # Bootstrap text-secondary / muted slate
RULE = "#dee2e6"       # Bootstrap border-color

# Actions & AI Prediction
ACTION = "#0d6efd"     # Bootstrap primary corporate blue
FORECAST = "#6f42c1"   # Corporate purple for predictions

# Severity levels with high-contrast text on solid fills
SEVERITY_COLORS = {
    "Low": "#198754",       # Bootstrap success green
    "Medium": "#ffc107",    # Bootstrap warning amber
    "High": "#b54700",      # Corporate amber-orange
    "Critical": "#dc3545",  # Bootstrap danger red
}
SEVERITY_TEXT = {
    "Low": "#ffffff",
    "Medium": "#000000",
    "High": "#ffffff",
    "Critical": "#ffffff",
}

# Prediction models
MODEL_COLORS = {
    "markov": "#0d6efd",
    "xgboost": "#6f42c1",
    "ngram": "#b54700",
}
MODEL_LABELS = {
    "markov": "Markov (40%)",
    "xgboost": "XGBoost (40%)",
    "ngram": "N-gram (20%)",
}

FONT_STACK = "system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"

# Aliases used by visualizations
FOG, WHITE = PAGE, CARD
BACKGROUND, PANEL, BORDER, TEXT = PAGE, CARD, RULE, INK
HARBOR = ACTION
INFO = BLUE = "#0d6efd"
PURPLE = FORECAST
GREEN, AMBER, ORANGE, RED = (SEVERITY_COLORS[k] for k in ("Low", "Medium", "High", "Critical"))
