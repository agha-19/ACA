-------------------------------------------------------

## 1. What was verified, and what was not

| Checked here (no internet in the build environment) | Not checked here |
|---|---|
| 63 automated tests pass (parsing, chains, ML, frameworks, PDF, icons, text contrast, layout variants) | The real Dash/Plotly website in a browser (colours, graph look, menus) |
| `python quick_test.py` passes | Real XGBoost (a scikit-learn boosting fallback is used when `xgboost` is not installed and the site says so) |
| Page routing, uploads and callbacks run against stand-ins for Dash | The appearance menu (font, size, background, icon colour) |
| Code compiles with Python 3.9 syntax rules (tested on 3.12) | Very large log files |

So the first time you start the site on your machine is the real test of the screen. If something looks wrong, send me a screenshot.
and recently added measures_resulits 
---------------------------------------------------------------------------------------------------

## 2. Install and run   

```bash
python -m venv .venv
source .venv/bin/activate          # Windows:  .venv\Scripts\activate
pip install -r requirements.txt
python quick_test.py               # 15 second smoke test: every line must say PASS
python tests/test_suite.py         # all tests: failures=0 errors=0
python app.py                      # then open http://127.0.0.1:8050
```

Python 3.9 or newer. If `xgboost` will not install, ignore it; on macOS `brew install libomp` usually fixes it.
Settings (all optional) go in a `.env` file: `MAX_UPLOAD_MB` (default 10), `APP_PORT` (8050), `APP_HOST`, `LOG_LEVEL`, `RANDOM_SEED` (42).

---------------------------------------------------------------------------------------------------

## 3. The website, page by page

The top bar has the six pages, and an **Appearance** menu (font, text size, background, icon colour).

| Page | What you do there | What you get |
|---|---|---|
| **Home** | Pick a curated scenario, or drop one or more log files, or load a bundled sample. If the logs contain several chains, pick one. | A status bar (detected format, event counts, chains found) and links to the other pages. |
| **Attack chain** | Read the story. Click a node in the graph. Sort and filter the timeline table. | The 14-stage tactic ribbon, the attack graph (solid = confirmed, dashed purple = predicted next), the timeline, and one card per step. |
| **Frameworks** | Open the accordion items. | The attack seen through ATT&CK, Cyber Kill Chain, NIST CSF, NIST SP 800-53, ISO 27001, OWASP Top 10, MITRE D3FEND and the Diamond Model, plus defensive recommendations. Each framework says if the mapping is official terminology, project-defined, or derived. |
| **AI predictions** | Read the cards. Expand "Reasoning". | The three most likely next tactics with calibrated confidence, the likely next techniques, each model's score, feature importance, validation numbers and the calibration result. |
| **Log analysis** | Look at counts and tables. | Detected format, total / matched / unmatched events, classification rate, severity and tactic charts, the matched events, and the **unmatched events** table for review. |
| **Report** | Type optional notes and press *Export PDF report*. | A PDF (16 sections) downloaded straight to your browser. |

How to read the **tactic ribbon** at the top of every result page: the 14 boxes are the ATT&CK tactics in order. A coloured box was observed
(the colour is the worst severity in that tactic). A hatched purple box is a predicted next tactic with its confidence.

---------------------------------------------------------------------------------------------------

## 4. Using your own logs

* **Any text log is accepted**, with any file name or extension. Several files at once are fine; their events are merged and chains are rebuilt from all of them.
* The seven formats below get full field extraction. Anything else is read as a **Generic text log**: each line becomes an event and is still matched against the ATT&CK signatures.
* Different layouts of the same format work too: multi-line JSON, one big JSON array, Windows line endings, UTF-8 BOM, UTF-16 (PowerShell exports), CSV with other column orders, quotes or `;`.
* Refused with a clear message: empty files, files over `MAX_UPLOAD_MB`, and real binaries (for example a raw `.evtx`; export it to XML first).

| Format | Looks like |
|---|---|
| Windows Event XML | `<Event>...</Event>` blocks |
| Syslog RFC 3164 | `<34>Aug  1 10:12:03 host sshd[22]: ...` |
| Syslog RFC 5424 | `<34>1 2026-08-01T10:12:03Z host app 22 ID47 [sd] message` |
| Suricata JSON | one JSON object per line (EVE) |
| CEF | `CEF:0\|Vendor\|Product\|1\|sig\|name\|5\|src=... dst=...` |
| Firewall CSV | header with at least `timestamp, action, src_ip, dst_ip` |
| EDR JSON | JSON with `sensor_id`, `process`, `network`, ... |

Try the files in `data/sample_logs/` (37 synthetic files). The `*_benign_baseline` and `*_recon_noise_only` files should produce **no chain**:
that is correct, the site tells you why instead of inventing an attack.

**Reading the result honestly.** A chain is only built when at least 3 distinct steps and 2 tactics are found in one session. Matching is by signatures,
so it can flag harmless things (a single failed login) and miss new attacks. Sessions are grouped by user, IP, /24 subnet and host within 24 hours; events with none of those
fall into one global fallback session.

---------------------------------------------------------------------------------------------------

## 5. How it works inside (the pipeline)

```
uploaded files -> detect format -> parse -> normalise -> match to ATT&CK -> group into sessions
   -> rebuild chain (AttackScenario of AttackStep) -> predict next tactic / technique   \
                                                  -> map to 8 frameworks                > pages -> PDF
```

| Stage | File | In one sentence |
|---|---|---|
| Validate and decode | `core/log_ingestor.py` | size and binary checks, UTF-8 / UTF-16 decoding |
| Detect and parse | `core/parsers.py`, `core/generic_parser.py` | one parser per format, plus the generic fallback |
| Match | `core/mitre_kb.py` | 81 techniques, weighted regex scores, threshold 0.5, otherwise "unmatched" |
| Sessions and chains | `core/attack_chain.py` | link related events, merge repeats, keep sessions with enough steps |
| Predict | `ml/` | Markov 40% + XGBoost 40% + N-gram 20%, temperature calibration, reasoning |
| Frameworks | `core/threat_frameworks.py` | step-by-step mapping and recommendations |
| Orchestration | `core/pipeline.py` | the one place that connects the stages (used by the site and the tests) |
| PDF | `reports/pdf_gen.py` | ReportLab report, built in memory |
| Website | `dashboard/` | pages, callbacks, figures, theme, icons |

**The AI part in plain words.** The models learn from 25 curated attack stories which tactic usually follows which. They predict the next *tactic*;
the likely *techniques* are worked out as P(tactic) x P(technique | tactic). The ensemble score is calibrated with one temperature value fitted
on out-of-fold predictions. The training set is small and synthetic: cross-validated top-1 accuracy is about 0.36 against 0.14 for always guessing the most common
tactic, so use predictions as hints for where to look, not as facts. More detail: `docs/AI_PREDICTION_GUIDE.md`.

---------------------------------------------------------------------------------------------------

## 6. Changing things

### Colours (one place per section)
The site uses only the palette you supplied: Shadow black `#101014`, Slate gray `#3d3d47`, Warm gray `#e6e6e6`, Light gray-blue `#d0d1db`, Off-white `#ebe7e0`,
Aubergine `#312335`, Royal purple `#5b2655`, Rose `#f2d0c4`, Amethyst `#987da5`, Slate `#88a4b8`, Tawny `#c28951`, Moss `#6f9954`, Green `#00A82D`, Lime `#CADA2A`,
Red `#DC191B`, Crimson `#BE0F34` (plus white and black). Two of the values you sent (`Ccff3`, `fsc518`) are not valid hex codes and are not used; send the corrected codes to add them.
A test (`tests/test_icons.py`) fails if any other colour sneaks into `soc.css` or `theme.py`.

Open `dashboard/assets/soc.css`; the block called **COLOR SLOTS** at the top is the only place colours are chosen.

| Section of the site | Colour now | CSS variable(s) |
|---|---|---|
| Page background (3 choices in Appearance; default Slate gray) | Slate gray / Shadow black / Slate | `--bg`, `--text-on-bg`, `html[data-bg=...]` |
| Cards, tables, chart surfaces | Off-white, edge Light gray-blue | `--card`, `--card-edge` |
| Text on cards | Aubergine, soft text Slate gray | `--text`, `--text-soft` |
| Top bar and menu | Aubergine bar, Off-white text, Rose active item | `--nav-bg`, `--nav-text`, `--nav-active-bg`, `--nav-active-text` |
| Buttons and the accent lines | Moss (hover Green) with near-black text | `--action`, `--action-text`, `--action-hover` |
| Links, link-card titles | Royal purple | `--link` |
| AI predictions (confidence, predicted nodes, hatch) | Royal purple, Rose hatch | `--forecast`, `--forecast-soft` |
| Severity (ribbon, graph, chips, tables) | Low Green, Medium Lime, High Tawny, Critical Red | `--low` ... `--critical` and `--low-text` ... `--critical-text` |
| Upload box, reference chips | Rose, Light gray-blue | `--upload-bg`, `--upload-hover`, `--chip-bg` |
| Icons | Slate (blue mode), Shadow black, or one colour per icon | `--icon-blue`, `--icon-black`, "icon colour modes" block |
| Model colours in charts | Slate, Amethyst, Tawny | `MODEL_COLORS` in `dashboard/theme.py` |

The charts and tables are drawn by Python, so a colour changed in `soc.css` must also be changed in `dashboard/theme.py`.
Every text and background pair is checked by `tests/test_contrast.py` to reach at least 4.5:1 (the web accessibility AA level); the measured ratios are 5.0 to 15.2.
The icons are decorative and always sit next to a text label; in the Blue mode the icon colour has a lower contrast (2.1:1 on the cards), the Black mode is 15:1.

### Fonts and size
Use **Appearance** on the site. To change the default, edit `font-family` in `soc.css` and `FONT_STACK` in `dashboard/theme.py`.

### Icons
Icons are simple line drawings in `dashboard/icon_shapes.py`. To change or add one: edit that file, run `python tools/build_icons_css.py`, and use `icon("name")` in the page code.
Colour comes from the *Icon colour* choice (blue, black, colourful).

### Add an ATT&CK technique
Add one `_technique(...)` entry to the list in `core/mitre_kb.py` (id, name, tactic, severity, description, regex patterns with weights, optional event ids). Run the tests.

### Add a log format
Write `parse_myformat(text)` in `core/parsers.py` returning a `ParseOutcome`, register it in `PARSERS`, and add a detection rule in `detect_format`. Add a sample file and a test.

### Add or change scenarios, sample logs
Edit `tools/build_scenarios.py` then `python tools/build_scenarios.py`; for logs edit `tools/sample_stories.py` and run `python tools/generate_sample_logs.py`.

### Tuning the analysis
Session gap (24 h), minimum steps (3) and tactics (2) are arguments of `AttackChainReconstructor` in `core/attack_chain.py`. The match threshold (0.5) is `MIN_MATCH_SCORE` in `core/mitre_kb.py`.

---------------------------------------------------------------------------------------------------

## 7. Project layout

```
app.py  config.py  quick_test.py  requirements.txt  .env.example
core/       models, mitre_kb, parsers, generic_parser, log_ingestor, attack_chain, threat_frameworks, scenario_loader, pipeline, errors, timeutils
ml/         engine, markov_model, ngram_model, xgb_model, feature_engineering, evaluation
dashboard/  layout, callbacks, tabs (page content), visualizations, view_models, theme, icons, icon_shapes, assets/{soc.css, icons.css}
reports/    pdf_gen
data/       scenarios/ (25 JSON)   sample_logs/ (37 files, 7 formats)
tools/      build_scenarios, generate_sample_logs, sample_stories, build_icons_css, build_code_explained
tests/      unit and integration tests (unittest, also run by pytest)
docs/       ARCHITECTURE.md, AI_PREDICTION_GUIDE.md, CODE_EXPLAINED.md
```

`docs/CODE_EXPLAINED.md` shows the real source line by line with an explanation under each block (Arabic). It currently covers the core, ML and
parsing files; the dashboard, frameworks and PDF files are still to come.

---------------------------------------------------------------------------------------------------

## 8. Tests

`python tests/test_suite.py` runs everything. Highlights: all seven formats parse and produce chains; the *same format in different layouts* (`tests/test_log_variants.py`);
unknown text is accepted as a generic log; benign and noise-only logs produce no chain; the Markov formula, ensemble weights and determinism; scenario-grouped
validation with no leakage; calibration; framework mapping and provenance labels; PDF generation; graph lane layout; icons and colour slots exist.

---------------------------------------------------------------------------------------------------

## 9. Limits

1. Signature matching gives false positives and false negatives; unmatched events are kept and shown, never hidden.
2. Session grouping is a heuristic; an attacker who changes user, host and IP at once breaks the chain.
3. The ML corpus is 25 synthetic scenarios; accuracy numbers describe that corpus only. The Markov model also uses a small hand-written prior, so the ensemble is part learned, part expert knowledge.
4. Only ATT&CK names are official; the other framework mappings are this project's own choices. The "Estimated Technique Risk Score" is not CVSS.
5. One run handles one set of files at a time; nothing is stored between runs; there is no login, so do not expose the site to a network.
6. Syslog 3164 has no year (2026 is assumed); timestamps without a zone are read as UTC.

## 10. Troubleshooting

| Problem | What to do |
|---|---|
| `ModuleNotFoundError` | activate the virtual environment and run `pip install -r requirements.txt` again |
| Port busy | `APP_PORT=8060 python app.py` |
| Page opens but is unstyled | the browser needs internet once for the Bootstrap CSS link in `app.py` |
| "No attack chain" after upload | normal for benign or scan-only logs; read the status bar message and the Log analysis page |
| A log is rejected | read the red message: empty, too large, or binary |
| Something looks wrong on screen | send a screenshot plus `pip freeze` lines for dash, plotly, dash-bootstrap-components |

