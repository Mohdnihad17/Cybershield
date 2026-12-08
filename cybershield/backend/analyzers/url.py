"""URL check. Looks only at the link itself (no network calls), using well-known phishing red flags."""
import ipaddress, re
from urllib.parse import urlparse
import requests
from .common import Result, advice
from . import intel, safenet

SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly'}
BAD_TLDS = {'xyz', 'top', 'click', 'loan', 'work', 'gq', 'tk', 'ml', 'cf', 'ga', 'zip', 'mov', 'icu', 'cyou', 'support', 'rest'}
KEYWORDS = ('login', 'signin', 'verify', 'update', 'secure', 'account', 'kyc', 'upi', 'refund', 'reward', 'bonus', 'claim', 'otp', 'wallet')
BRANDS = {  # brand name -> its official domains. Extend this list freely.
    'paytm': {'paytm.com'}, 'phonepe': {'phonepe.com'}, 'gpay': {'google.com', 'pay.google.com'}, 'npci': {'npci.org.in'},
    'sbi': {'sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'}, 'onlinesbi': {'onlinesbi.sbi', 'sbi.co.in'},
    'hdfc': {'hdfcbank.com', 'hdfc.com'}, 'hdfcbank': {'hdfcbank.com'}, 'icici': {'icicibank.com'}, 'icicibank': {'icicibank.com'},
    'axisbank': {'axisbank.com'}, 'kotak': {'kotak.com'}, 'pnbindia': {'pnbindia.in'}, 'bankofbaroda': {'bankofbaroda.in'},
    'amazon': {'amazon.in', 'amazon.com', 'amazon.co.uk'}, 'flipkart': {'flipkart.com'}, 'myntra': {'myntra.com'},
    'swiggy': {'swiggy.com'}, 'zomato': {'zomato.com'}, 'irctc': {'irctc.co.in'}, 'epfindia': {'epfindia.gov.in'},
    'incometax': {'incometax.gov.in'}, 'uidai': {'uidai.gov.in'}, 'digilocker': {'digilocker.gov.in'},
    'indiapost': {'indiapost.gov.in'}, 'bluedart': {'bluedart.com'}, 'delhivery': {'delhivery.com'}, 'dtdc': {'dtdc.in', 'dtdc.com'},
    'jio': {'jio.com'}, 'airtel': {'airtel.in'}, 'netflix': {'netflix.com'}, 'paypal': {'paypal.com'},
    'microsoft': {'microsoft.com'}, 'whatsapp': {'whatsapp.com'}, 'facebook': {'facebook.com'}, 'instagram': {'instagram.com'},
    'google': {'google.com', 'google.co.in', 'withgoogle.com'}}
HOMOGLYPHS = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '5': 's', '$': 's', '@': 'a'})
SECOND_LEVEL = {'co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'nic'}

def normalize(raw):
    raw = raw.strip()
    return raw if re.match(r'^[a-z][a-z0-9+.-]*://', raw, re.I) else 'https://' + raw

def registered_domain(host):
    p = host.split('.')
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in SECOND_LEVEL:
        return '.'.join(p[-3:])
    return '.'.join(p[-2:])

def _skeleton(text):
    """Turns look-alike characters back into the letters they imitate (paytrn -> paytm, amaz0n -> amazon)."""
    return text.lower().translate(HOMOGLYPHS).replace('rn', 'm').replace('vv', 'w')

def levenshtein(a, b):
    """Number of single-letter edits needed to turn a into b."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def lookalike(reg):
    """Returns (brand, part) when a domain is a near-copy of a known brand (typosquatting), else None."""
    for part in (p for p in re.split(r'[-.]', reg.split('.')[0]) if len(p) >= 5):
        sk = _skeleton(part)
        for brand, official in BRANDS.items():
            if len(brand) < 5 or reg in official or part == brand:
                continue
            d = levenshtein(sk, brand)
            if sk == brand or d == 1 or (len(brand) >= 8 and d == 2):
                return brand, part
    return None

def assess(raw):
    """Returns (findings, host, score). Each finding is (severity, title, description, weight)."""
    f = []
    u = urlparse(normalize(raw))
    host = (u.hostname or '').lower()
    reg = registered_domain(host)
    try:
        ipaddress.ip_address(host)
        f.append(('high', 'IP address instead of a domain', 'Real services rarely use a raw IP address in a link.', 30))
    except ValueError:
        pass
    if u.scheme == 'http':
        f.append(('medium', 'Not using HTTPS', 'The link does not use an encrypted connection.', 12))
    if '@' in u.netloc:
        f.append(('high', 'Contains "@" in the address', f'The destination host is {host}. The text before @ is user information.', 25))
    if 'xn--' in host:
        f.append(('high', 'Look-alike (punycode) domain', 'The domain uses special characters that can imitate a trusted name.', 25))
    if len(raw) > 75:
        f.append(('low', 'Very long URL', 'Long links are sometimes used to hide the real address.', 6))
    if len(host.split('.')) - len(reg.split('.')) >= 3:
        f.append(('medium', 'Many subdomains', 'Lots of subdomains can make a fake site look official.', 10))
    if host.count('-') >= 3:
        f.append(('low', 'Many hyphens in the domain', 'Domains stuffed with hyphens are common in fake sites.', 6))
    tld = host.rsplit('.', 1)[-1]
    if tld in BAD_TLDS:
        f.append(('medium', 'Domain ending often abused', f'.{tld} domains are frequently used in scams.', 14))
    if reg in SHORTENERS:
        f.append(('medium', 'Shortened link', 'Short links hide the real destination.', 18))
    hits = [k for k in KEYWORDS if k in (host + u.path).lower()]
    if hits:
        f.append(('medium' if len(hits) > 1 else 'low', 'Sensitive-sounding words', f'Found: {", ".join(hits)}.', min(15, 5 * len(hits))))
    tokens = set(re.split(r'[.\-]', host))
    brand_hit = False
    for brand, official in BRANDS.items():
        if brand in tokens and reg not in official:
            name = brand.upper() if len(brand) <= 4 else brand.title()
            f.append(('high', f'Possible {name} impersonation', f'The domain uses "{brand}" but is not an official {name} domain.', 35))
            brand_hit = True
            break
    if not brand_hit and (hit := lookalike(reg)):
        brand, part = hit
        f.append(('medium', f'Look-alike of {brand.title()}', f'"{part}" is almost identical to "{brand}" but this is not an official {brand.title()} domain (typosquatting).', 25))
    try:
        if u.port not in (None, 80, 443):
            f.append(('low', 'Unusual port', f'The link uses port {u.port}.', 8))
    except ValueError:
        f.append(('medium', 'Invalid port', 'The link has a malformed port number.', 10))
    if not f:
        f.append(('info', 'No common red flags found', 'This only checks the link itself. It does not prove the site is safe.', 0))
    return f, host, min(100, sum(x[3] for x in f))

def analyze(raw):
    res = Result('url', raw.strip()[:120])
    first = normalize(raw)
    findings, host, score = assess(raw)
    for x in findings:
        res.add(*x)
    if not safenet.offline():
        urls = [first]
        try:                                    # follow redirects and judge where the link REALLY goes
            final, hops = safenet.follow(first)
            if len(hops) > 1:
                urls.append(final)
                res.add('info', 'Link redirects', f'It forwards through {len(hops) - 1} redirect(s) to {final[:90]}.', 0)
                for sev, title, desc, w in assess(final)[0]:
                    if sev != 'info':
                        res.add(sev, f'Final destination: {title}', desc, round(w * 0.8))
        except (ValueError, requests.RequestException):
            pass
        sources = intel.check_all(urls)
        if sources:
            res.extra['sources'] = sources
            intel.apply(res, sources)
    advice(res, min(100, sum(f['_w'] for f in res.findings)))
    return res
