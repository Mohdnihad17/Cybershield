"""Safe network helpers. Every outbound request goes through these so internal addresses are never contacted."""
import ipaddress, os, socket
from urllib.parse import urljoin, urlparse
import requests

TIMEOUT = 5
UA = {'User-Agent': 'CyberShield-Scanner/1.0'}

def offline():
    """INTEL_OFFLINE=1 switches off every network lookup (used by the tests)."""
    return os.environ.get('INTEL_OFFLINE') == '1'

def assert_public(host):
    """Blocks requests to internal addresses (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError('Could not find that domain. Check the spelling.')
    if not all(ipaddress.ip_address(i[4][0]).is_global for i in infos):
        raise ValueError('Only public websites can be scanned.')

def follow(url, max_hops=5):
    """Follows redirects one hop at a time, checking every hop is public. Returns (final_url, [all urls])."""
    hops = [url]
    for _ in range(max_hops):
        assert_public(urlparse(url).hostname)
        r = requests.get(url, timeout=TIMEOUT, allow_redirects=False, stream=True, headers=UA)
        r.close()
        if r.is_redirect and r.headers.get('location'):
            url = urljoin(url, r.headers['location'])
            hops.append(url)
        else:
            break
    return url, hops
