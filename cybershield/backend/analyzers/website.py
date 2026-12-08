"""Website check. Makes real network requests: TLS certificate, security headers, WHOIS and (optional) Safe Browsing."""
import ipaddress, os, socket, ssl, time
from urllib.parse import urljoin, urlparse
import requests
from .common import Result, advice
from . import url as url_check, intel
from .safenet import assert_public
try:
    import whois
except ImportError:
    whois = None

TIMEOUT = 6
HEADERS = [('Strict-Transport-Security', 'medium', 8, 'Tells browsers to always use HTTPS.'),
           ('Content-Security-Policy', 'medium', 8, 'Limits what scripts and content the page may load.'),
           ('X-Content-Type-Options', 'low', 4, 'Stops browsers guessing file types.'),
           ('Referrer-Policy', 'low', 3, 'Controls how much address info is shared with other sites.'),
           ('X-Frame-Options', 'low', 4, 'Protects against the page being embedded in a hidden frame.'),
           ('Permissions-Policy', 'low', 2, 'Limits access to camera, microphone and location.')]

def check_ssl(host, res):
    rows = []
    try:
        with socket.create_connection((host, 443), timeout=TIMEOUT) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host) as ss:
            cert, ver = ss.getpeercert(), ss.version()
    except ssl.SSLCertVerificationError as e:
        res.add('critical', 'Certificate not trusted', f'{e.verify_message}.', 45)
        return [{'label': 'Status', 'value': 'Certificate not trusted'}]
    except (OSError, ssl.SSLError):
        res.add('info', 'TLS check inconclusive', 'The scanner could not complete the connection on port 443. Certificate trust could not be checked.', 0)
        return [{'label': 'Status', 'value': 'Unable to verify'}]
    days = int((ssl.cert_time_to_seconds(cert['notAfter']) - time.time()) / 86400)
    issuer, subject = dict(x[0] for x in cert['issuer']), dict(x[0] for x in cert['subject'])
    rows = [{'label': 'Status', 'value': 'Trusted certificate'}, {'label': 'Issued to', 'value': subject.get('commonName', 'Unknown')},
            {'label': 'Issuer', 'value': issuer.get('organizationName') or issuer.get('commonName', 'Unknown')},
            {'label': 'Expires', 'value': f'{cert["notAfter"]} ({days} days left)'}, {'label': 'Protocol', 'value': ver}]
    if days < 15:
        res.add('medium', 'Certificate expires soon', f'Only {days} days left.', 8)
    return rows

def fetch(url):
    """Follows up to 3 redirects, checking every hop is a public host."""
    for _ in range(4):
        assert_public(urlparse(url).hostname)
        r = requests.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True, headers={'User-Agent': 'CyberShield-Scanner/1.0'})
        r.close()
        if r.is_redirect and r.headers.get('location'):
            url = urljoin(url, r.headers['location'])
            continue
        break
    return r, url

def check_headers(url, res):
    try:
        r, final = fetch(url)
    except requests.RequestException:
        res.add('info', 'Header check inconclusive', 'The scanner could not read the response. Header configuration is unknown.', 0)
        return [{'label': 'Status', 'value': 'No response'}]
    rows = [{'label': 'Final address', 'value': final[:80]}, {'label': 'HTTP status', 'value': str(r.status_code)}]
    for name, sev, weight, why in HEADERS:
        present = name in r.headers or (name == 'X-Frame-Options' and 'frame-ancestors' in r.headers.get('Content-Security-Policy', ''))
        rows.append({'label': name, 'value': 'Present' if present else 'Missing'})
        if not present:
            res.add(sev, f'Missing {name}', f'{why} Missing headers are a hardening gap, not proof of a scam.', weight)
    return rows

def check_domain(host, res):
    if whois is None:
        return [{'label': 'WHOIS', 'value': 'Not available (python-whois not installed)'}]
    try:
        w = whois.whois(url_check.registered_domain(host))
        created = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        expires = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
        rows = [{'label': 'Registrar', 'value': str(w.registrar or 'Unknown')}]
        if created:
            age = (time.time() - created.timestamp()) / 86400
            rows += [{'label': 'Registered', 'value': created.strftime('%Y-%m-%d')}, {'label': 'Domain age', 'value': f'{int(age)} days'}]
            if age < 30:
                res.add('high', 'Very new domain', f'Registered only {int(age)} days ago. Many scam sites are new.', 30)
            elif age < 180:
                res.add('medium', 'Recently registered domain', f'Registered {int(age)} days ago.', 15)
        if expires:
            rows.append({'label': 'Expires', 'value': expires.strftime('%Y-%m-%d')})
        return rows
    except Exception:
        return [{'label': 'WHOIS', 'value': 'Lookup unavailable for this domain'}]

def check_reputation(url, res):
    sources = intel.check_all([url])
    res.extra['sources'] = sources
    intel.apply(res, sources)
    label = {'listed': 'Listed', 'clean': 'Not listed', 'unavailable': 'Unavailable', 'not_configured': 'Not configured'}
    return [{'label': x['name'], 'value': label[x['status']] + (f": {x['detail']}" if x['status'] == 'listed' else '')} for x in sources] \
        or [{'label': 'Reputation sources', 'value': 'Disabled'}]

def analyze(target):
    url = url_check.normalize(target)
    host = (urlparse(url).hostname or '').lower()
    if '.' not in host:
        raise ValueError('Enter a valid domain, e.g. example.com')
    assert_public(host)
    res = Result('website', host)
    flags, _, _ = url_check.assess(url)
    for sev, title, desc, w in flags:
        if sev != 'info':
            res.add(sev, title, desc, w)
    res.extra['sections'] = {'ssl': check_ssl(host, res), 'headers': check_headers(url, res),
                             'domain': check_domain(host, res), 'reputation': check_reputation(url, res)}
    if not res.findings:
        res.add('info', 'No issues found', 'These checks do not prove a site is safe.', 0)
    advice(res, min(100, sum(f['_w'] for f in res.findings)))
    return res
