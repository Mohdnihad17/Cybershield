"""Tiny SQLite store. Saves each finished scan (never the password itself)."""
import json, os, sqlite3
from contextlib import closing

PATH = os.environ.get('DB_PATH', os.path.join(os.path.dirname(__file__), 'cybershield.db'))

def _run(sql, args=(), write=False):
    with closing(sqlite3.connect(PATH)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql, args).fetchall()
        if write:
            conn.commit()
        return rows

def init():
    _run('CREATE TABLE IF NOT EXISTS scans (scan_id TEXT PRIMARY KEY, type TEXT, risk_score INTEGER, '
         'risk_level TEXT, scanned_at TEXT, result_json TEXT)', write=True)

def save(r):
    _run('INSERT INTO scans VALUES (?,?,?,?,?,?)',
         (r['scan_id'], r['type'], r['risk_score'], r['risk_level'], r['scanned_at'], json.dumps(r)), write=True)

def history(limit=100):
    rows = _run('SELECT result_json FROM scans ORDER BY scanned_at DESC LIMIT ?', (limit,))
    return [json.loads(r['result_json']) for r in rows]

def stats():
    t = _run('SELECT COUNT(*) AS total, SUM(risk_score >= 25) AS threats, SUM(risk_score < 25) AS safe, '
             'MAX(scanned_at) AS last FROM scans')[0]
    by = {r['risk_level']: r['n'] for r in _run('SELECT risk_level, COUNT(*) AS n FROM scans GROUP BY risk_level')}
    return {'total': t['total'] or 0, 'threats': t['threats'] or 0, 'safe': t['safe'] or 0, 'last_scan': t['last'],
            'by_risk': {k: by.get(k, 0) for k in ('low', 'medium', 'high', 'critical')}}
