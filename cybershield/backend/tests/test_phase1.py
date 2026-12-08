"""Unit tests for Phase 1.  Run from backend/:  python -m unittest tests.test_phase1 -v
Network calls are replaced with fakes, so these tests run offline."""
import os, unittest
from unittest import mock
from analyzers import intel, message, safenet, url
from analyzers.common import Result

def fake_response(json_data=None, text=''):
    r = mock.MagicMock(); r.json.return_value = json_data; r.text = text; r.raise_for_status.return_value = None
    return r

class Lookalike(unittest.TestCase):
    def test_catches_typosquats(self):
        self.assertEqual(url.lookalike('paytrn.com')[0], 'paytm')        # rn looks like m
        self.assertEqual(url.lookalike('amaz0n-offers.top')[0], 'amazon')  # 0 looks like o
        self.assertEqual(url.lookalike('hdfcbankk.com')[0], 'hdfcbank')    # one extra letter
    def test_leaves_real_sites_alone(self):
        for d in ('paytm.com', 'hdfcbank.com', 'wikipedia.org', 'github.com', 'incometax.gov.in'):
            self.assertIsNone(url.lookalike(d), d)

class Negation(unittest.TestCase):
    def setUp(self): self.env = mock.patch.dict(os.environ, {'INTEL_OFFLINE': '1'}); self.env.start()
    def tearDown(self): self.env.stop()
    def test_warning_is_not_a_scam(self):
        self.assertLess(message.analyze('Your OTP is 482910. Do not share this OTP with anyone.').build()['risk_score'], 25)
    def test_request_is_a_scam(self):
        self.assertGreaterEqual(message.analyze('Share the OTP sent to your number to continue.').build()['risk_score'], 25)

class Sources(unittest.TestCase):
    def test_urlhaus_listed_clean_unconfigured_down(self):
        with mock.patch.dict(os.environ, {'URLHAUS_AUTH_KEY': 'k'}):
            with mock.patch('requests.post', return_value=fake_response({'query_status': 'ok', 'url_status': 'online', 'threat': 'malware_download'})):
                self.assertEqual(intel.urlhaus('http://x.test/a')['status'], 'listed')
            with mock.patch('requests.post', return_value=fake_response({'query_status': 'no_results'})):
                self.assertEqual(intel.urlhaus('http://x.test/a')['status'], 'clean')
            with mock.patch('requests.post', side_effect=intel.requests.ConnectionError()):
                self.assertEqual(intel.urlhaus('http://x.test/a')['status'], 'unavailable')
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(intel.urlhaus('http://x.test/a')['status'], 'not_configured')
    def test_openphish_feed(self):
        intel._feed.update(urls=set(), hosts=set(), at=0.0)
        with mock.patch('requests.get', return_value=fake_response(text='http://bad.example/login\n')):
            self.assertEqual(intel.openphish('http://bad.example/login')['status'], 'listed')
            self.assertEqual(intel.openphish('http://bad.example/other')['status'], 'listed')   # same host
            self.assertEqual(intel.openphish('https://good.example/')['status'], 'clean')
    def test_openphish_down(self):
        intel._feed.update(urls=set(), hosts=set(), at=0.0)
        with mock.patch('requests.get', side_effect=intel.requests.ConnectionError()):
            self.assertEqual(intel.openphish('http://x.test')['status'], 'unavailable')
    def test_worst_result_wins_and_adds_finding(self):
        fake = lambda status: (lambda u: {'name': 'A', 'status': status, 'detail': u})
        with mock.patch.object(intel, 'SOURCES', ((fake('listed'), 'A'),)), mock.patch.dict(os.environ, {}, clear=True):
            sources = intel.check_all(['http://a.test', 'http://b.test'])
        self.assertEqual(sources[0]['status'], 'listed')
        res = Result('url', 'x'); intel.apply(res, sources)
        self.assertEqual(res.findings[0]['severity'], 'critical')

class Network(unittest.TestCase):
    def test_internal_addresses_blocked(self):
        for host in ('127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254'):
            with self.assertRaises(ValueError, msg=host): safenet.assert_public(host)
    def test_redirect_target_is_judged(self):
        hops = ['https://bit.ly/x', 'https://sbi-kyc-update.top/login']
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch('analyzers.url.safenet.follow', return_value=(hops[1], hops)), \
             mock.patch('analyzers.url.intel.check_all', return_value=[]):
            titles = [f['title'] for f in url.analyze('https://bit.ly/x').build()['findings']]
        self.assertIn('Link redirects', titles)
        self.assertTrue(any(t.startswith('Final destination') for t in titles))

if __name__ == '__main__':
    unittest.main()
