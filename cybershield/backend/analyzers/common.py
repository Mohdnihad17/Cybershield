"""Shared result builder. Every analyzer fills a Result, and build() makes the JSON the frontend expects."""
import uuid
from datetime import datetime, timezone

def level_for(score):
    return 'critical' if score >= 75 else 'high' if score >= 50 else 'medium' if score >= 25 else 'low'

class Result:
    def __init__(self, type_, preview):
        self.type, self.preview = type_, preview
        self.findings, self.recs, self.extra, self.score = [], [], {}, None

    def add(self, severity, title, description, weight=0):
        self.findings.append({'title': title, 'description': description, 'severity': severity, '_w': weight})

    def rec(self, *texts):
        for t in texts:
            if t not in self.recs:
                self.recs.append(t)

    def build(self):
        score = self.score if self.score is not None else min(100, sum(f['_w'] for f in self.findings))
        return {'scan_id': uuid.uuid4().hex, 'type': self.type, 'risk_score': score, 'risk_level': level_for(score),
                'input_preview': self.preview,
                'findings': [{k: v for k, v in f.items() if k != '_w'} for f in self.findings],
                'recommendations': self.recs,
                'scanned_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), **self.extra}

def advice(res, score):
    """Recommendations shared by the link-based checks."""
    if score >= 25:
        res.rec('Do not enter passwords, OTPs or card details on this site.',
                'If the link came in an unexpected message, do not open it.')
    else:
        res.rec('For banking or payments, type the official address yourself instead of using a link.')
    if score >= 50:
        res.rec('If you lost money, call 1930 or report at cybercrime.gov.in right away.')
