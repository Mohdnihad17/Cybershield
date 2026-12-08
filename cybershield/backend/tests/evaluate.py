"""Measures detection quality on tests/dataset.csv.   Run from backend/:  python -m tests.evaluate
A scan counts as "flagged" when risk_score >= 25 (medium or higher). Network lookups are switched off so results are repeatable."""
import csv, os, sys
os.environ['INTEL_OFFLINE'] = '1'
from analyzers import message, url

def run(name='dataset.csv'):
    rows = list(csv.DictReader(open(os.path.join(os.path.dirname(__file__), name), encoding='utf-8')))
    stats, wrong = {}, []
    for r in rows:
        res = (message.analyze if r['kind'] == 'message' else url.analyze)(r['text']).build()
        flagged, scam = res['risk_score'] >= 25, r['label'] == 'scam'
        for key in (r['kind'], 'ALL'):
            s = stats.setdefault(key, dict(tp=0, fp=0, tn=0, fn=0))
            s['tp' if flagged and scam else 'fp' if flagged else 'fn' if scam else 'tn'] += 1
        if flagged != scam:
            wrong.append(('FALSE ALARM' if flagged else 'MISSED', res['risk_score'], r['text'][:90]))
    return stats, wrong

def show(stats, wrong):
    for key in ('message', 'url', 'ALL'):
        s = stats[key]; n = sum(s.values())
        prec = s['tp'] / (s['tp'] + s['fp']) if s['tp'] + s['fp'] else 0
        rec = s['tp'] / (s['tp'] + s['fn']) if s['tp'] + s['fn'] else 0
        print(f"{key:8} n={n:3}  precision={prec:.0%}  recall={rec:.0%}  accuracy={(s['tp'] + s['tn']) / n:.0%}  "
              f"[caught={s['tp']} missed={s['fn']} false_alarms={s['fp']} correct_legit={s['tn']}]")
    for kind, score, text in wrong:
        print(f'  {kind:11} score={score:3}  {text}')

if __name__ == '__main__':
    show(*run(sys.argv[1] if len(sys.argv) > 1 else 'dataset.csv'))
