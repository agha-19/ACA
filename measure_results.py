"""Reproduces Table 5.1 (ingestion and chain reconstruction on the sample logs) and times one full analysis.
Run from the project root (the folder containing app.py):  python measure_results.py
"""
import glob, os, time
from collections import defaultdict
from core.log_ingestor import LogIngestionModule
from core.attack_chain import AttackChainReconstructor

ing, rec = LogIngestionModule(), AttackChainReconstructor()
rows = defaultdict(lambda: [0, 0, 0, 0, 0, 0.0])
for path in sorted(glob.glob(os.path.join('data', 'sample_logs', '*', '*'))):
    start = time.perf_counter()
    result = ing.ingest(os.path.basename(path), open(path, 'rb').read())
    chains = rec.reconstruct(result.events, os.path.basename(path)).scenarios
    elapsed = time.perf_counter() - start
    r = rows[result.stats.detected_format]
    r[0] += 1; r[1] += len(result.events); r[2] += sum(e.is_matched for e in result.events)
    r[3] += len(chains); r[4] += result.stats.skipped_records; r[5] = max(r[5], elapsed)

print('%-20s %5s %7s %8s %7s %8s %12s' % ('Format', 'Files', 'Events', 'Matched', 'Chains', 'Skipped', 'Slowest (s)'))
tot = [0, 0, 0, 0, 0, 0.0]
for fmt, r in rows.items():
    print('%-20s %5d %7d %8d %7d %8d %12.2f' % ((fmt,) + tuple(r)))
    for i in range(5): tot[i] += r[i]
    tot[5] = max(tot[5], r[5])
print('%-20s %5d %7d %8d %7d %8d %12.2f' % (('Total',) + tuple(tot)))

# end-to-end timing for one typical file: ingest, reconstruct, predict, map, PDF
from core.pipeline import AnalysisPipeline
pipeline = AnalysisPipeline()
pipeline.ensure_trained()
path = os.path.join('data', 'sample_logs', 'windows', 'windows_01_bruteforce_psexec_exfil.xml')
start = time.perf_counter()
analysis = pipeline.analyze_log(os.path.basename(path), open(path, 'rb').read())
bundle = pipeline.analyze_scenario(analysis.scenarios[0], analysis.stats)
pdf = pipeline.generate_report(bundle, '')
print('\nEnd-to-end (ingest, reconstruct, predict, map, PDF) for %s: %.2f s (models already trained)' % (os.path.basename(path), time.perf_counter() - start))
print('XGBoost backend:', pipeline.predictor.xgb.backend)
