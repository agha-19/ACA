# AI Attack Chain Analyzer

- <AOU>

**Faculty of Computer Studies - Cyber Security Department**  
**TM471: Final Year Project, May 2026 ,Jan 2027**  
**Student:** Mohamed Fayez Agha (ID: 23512320)  
**Academic Supervisor:** Dr. Mona Abbas  

A standalone, privacy-preserving web platform for Security Operations Centre (SOC) analysts. It ingests raw heterogeneous security logs across 7 formats (or curated attack scenarios), classifies events against MITRE ATT&CK Enterprise signatures, reconstructs coherent multi-stage attack chains, maps every technique simultaneously across 8 threat-intelligence frameworks, and forecasts the adversary's next moves using a tri-model machine learning ensemble (Markov + XGBoost + N-gram) with calibrated confidence scores.

Everything runs on your local machine and **in-memory**: uploaded telemetry logs, intermediate representations, and generated reports are never persisted to disk or sent to external cloud APIs(how it is light and secure).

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

## 2. Install and run  (important) 
I've bulit the proejct to recieve the dependcies from .venv walk throught the steps below :

-open cmd on the folder of prject path then:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows:  .venv\Scripts\activate
pip install -r requirements.txt
python quick_test.py               
python tests/test_suite.py         # all tests: failures=0 (errors=0)
python app.py                      # then open http://127.0.0.1:8050
```

