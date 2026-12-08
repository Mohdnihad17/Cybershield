"""Threat-intelligence lookups: is this link ALREADY known to be bad?
Each source returns {'name', 'status', 'detail'} where status is listed / clean / unavailable / not_configured.
A source that is down or has no key never crashes a scan."""
import os, threading, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
import requests
from . import safenet

FEED_URL, FEED_TTL = 'https://openphish.com/feed.txt', 3600
_feed = {'urls': set(), 'hosts': set(), 'at': 0.0}
_lock = threading.Lock()
ORDER = {'listed': 3, 'clean': 2, 'unavailable': 1, 'not_configured': 0}

def _r(name, status, detail=''):
    return {'name': name, 'status': status, 'detail': detail}

def urlhaus(url):
    key = os.environ.get('URLHAUS_AUTH_KEY')
    if not key:
        return _r('URLhaus', 'not_configured', 'Set URLHAUS_AUTH_KEY to enable.')
    try:
        resp = requests.post('https://urlhaus-api.abuse.ch/v1/url/', data={'url': url}, headers={'Auth-Key': key}, timeout=safenet.TIMEOUT)
        resp.raise_for_status()
        d = resp.json()
    except (requests.RequestException, ValueError):
        return _r('URLhaus', 'unavailable', 'Lookup failed.')
    status = d.get('query_status')
    if status == 'ok':
        return _r('URLhaus', 'listed', f"{url[:70]}: status {d.get('url_status', 'unknown')}, threat {d.get('threat', 'unknown')}.")
    if status == 'no_results':
        return _r('URLhaus', 'clean', 'Not listed.')
    return _r('URLhaus', 'unavailable', f'Unexpected reply ({status}).')

def _load_feed():
    with _lock:
        if time.time() - _feed['at'] < FEED_TTL:
            return bool(_feed['urls'])
        try:
            resp = requests.get(FEED_URL, timeout=safenet.TIMEOUT)
            resp.raise_for_status()
        except requests.RequestException:
            _feed['at'] = time.time() - FEED_TTL + 300      # try again in 5 minutes
            return bool(_feed['urls'])
        urls = {u.strip().rstrip('/') for u in resp.text.splitlines() if u.strip()}
        _feed.update(urls=urls, hosts={(urlparse(u).hostname or '').lower() for u in urls}, at=time.time())
        return bool(urls)

def openphish(url):
    if not _load_feed():
        return _r('OpenPhish', 'unavailable', 'Feed could not be downloaded.')
    host = (urlparse(url).hostname or '').lower()
    if url.strip().rstrip('/') in _feed['urls']:
        return _r('OpenPhish', 'listed', f'{url[:70]}: exact link is in the phishing feed.')
    if host in _feed['hosts']:
        return _r('OpenPhish', 'listed', f'{host}: this site appears in the phishing feed.')
    return _r('OpenPhish', 'clean', 'Not listed.')

def safe_browsing(url):
    key = os.environ.get('GOOGLE_SAFE_BROWSING_KEY')
    if not key:
        return _r('Google Safe Browsing', 'not_configured', 'Set GOOGLE_SAFE_BROWSING_KEY to enable.')
    body = {'client': {'clientId': 'cybershield', 'clientVersion': '1.0'}, 'threatInfo': {
            'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            'platformTypes': ['ANY_PLATFORM'], 'threatEntryTypes': ['URL'], 'threatEntries': [{'url': url}]}}
    try:
        resp = requests.post('https://safebrowsing.googleapis.com/v4/threatMatches:find', params={'key': key}, json=body, timeout=safenet.TIMEOUT)
        resp.raise_for_status()
        matches = resp.json().get('matches', [])
    except (requests.RequestException, ValueError):
        return _r('Google Safe Browsing', 'unavailable', 'Lookup failed.')
    if matches:
        return _r('Google Safe Browsing', 'listed', f"{url[:70]}: {', '.join(sorted({m['threatType'] for m in matches}))}.")
    return _r('Google Safe Browsing', 'clean', 'Not listed.')

SOURCES = ((urlhaus, 'URLhaus'), (openphish, 'OpenPhish'), (safe_browsing, 'Google Safe Browsing'))

def _safe(fn, name, url):
    try:
        return fn(url)
    except Exception:
        return _r(name, 'unavailable', 'Lookup failed.')

def check_all(urls):
    """Checks up to 4 URLs against every source in parallel; returns one merged row per source (worst result wins)."""
    urls = list(dict.fromkeys(urls))[:4]
    if safenet.offline() or not urls:
        return []
    jobs = [(fn, name, u) for fn, name in SOURCES for u in urls]
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda j: _safe(*j), jobs))
    merged = {}
    for r in results:
        if r['name'] not in merged or ORDER[r['status']] > ORDER[merged[r['name']]['status']]:
            merged[r['name']] = r
    return [merged[name] for _, name in SOURCES]

def apply(res, sources):
    """Adds a critical finding for every source that lists the link."""
    for s in sources:
        if s['status'] == 'listed':
            res.add('critical', f"Listed by {s['name']}", s['detail'], 60)
            res.rec('Do not open this link. It is on a known-bad list.')
