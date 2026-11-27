"""Tests for ReconOne Group B modules (Sections 4-7).

Offline by design: the domain example.invalid can never resolve, so every
live probe fails fast and the modules must still return a well-formed dict
with status/note/errors (partial is accepted). No network is required.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconone.apidiscovery import run_apidiscovery
from reconone.content import run_content, WORDLIST
from reconone.fingerprint import run_fingerprint
from reconone.livehosts import run_livehosts

DOMAIN = "example.invalid"


def fake_context(**overrides):
    ctx = {
        "homepage_url": "https://example.invalid/",
        "homepage_text": (
            '<html><head><title>Test Page</title>'
            '<meta name="generator" content="WordPress 6.0" />'
            '<script src="/static/jquery-3.4.1.min.js"></script>'
            '</head><body><a href="/wp-includes/js/wp-embed.js">x</a>'
            'ws://example.invalid/socket wss://example.invalid/live</body></html>'),
        "assets": {"subdomains": ["api.example.invalid"],
                   "tls": {"sans": ["example.invalid", "www.example.invalid"]}},
        "urls": {"crawled": ["https://example.invalid/about"],
                 "archive_urls": ["https://example.invalid/old-page"]},
        "jsapi": {"openapi": [{"url": "https://example.invalid/openapi.json",
                               "paths": ["/api/users"], "path_count": 1, "status": 200}],
                  "js_files": []},
        "config": {"browser": False},
    }
    ctx.update(overrides)
    return ctx


def assert_well_formed(test, result, keys):
    test.assertIsInstance(result, dict)
    test.assertIn(result.get("status"), ("ok", "partial", "skipped", "failed"))
    test.assertIsInstance(result.get("note"), str)
    test.assertIsInstance(result.get("errors"), list)
    for key in keys:
        test.assertIn(key, result, "missing key %s" % key)


class TestLivehosts(unittest.TestCase):
    def test_run_livehosts_passive(self):
        result = run_livehosts(DOMAIN, timeout=2, active=False,
                               context=fake_context())
        assert_well_formed(self, result,
                           ["live_hosts", "port_scan", "nonstandard_web_ports",
                            "screenshots", "service_banners"])
        # Homepage host first, then the context subdomain (capped at 30).
        self.assertEqual(result["live_hosts"][0]["host"], DOMAIN)
        self.assertIn("api.example.invalid",
                      [h["host"] for h in result["live_hosts"]])
        # Passive mode must not scan ports or non-standard web ports.
        self.assertEqual(result["port_scan"]["status"], "skipped")
        self.assertIn("Active only", result["port_scan"]["note"])
        self.assertEqual(result["nonstandard_web_ports"]["status"], "skipped")
        self.assertTrue(result["nonstandard_web_ports"]["candidates"])
        self.assertEqual(result["screenshots"]["status"], "skipped")

    def test_run_livehosts_no_context(self):
        result = run_livehosts(DOMAIN, timeout=2, active=False, context=None)
        assert_well_formed(self, result,
                           ["live_hosts", "port_scan", "nonstandard_web_ports",
                            "screenshots", "service_banners"])
        self.assertEqual(len(result["live_hosts"]), 1)

    def test_run_livehosts_browser_requested(self):
        result = run_livehosts(DOMAIN, timeout=2, active=False,
                               context=fake_context(config={"browser": True}))
        self.assertEqual(result["screenshots"]["status"], "skipped")
        self.assertIn("browser module", result["screenshots"]["note"])


class TestFingerprint(unittest.TestCase):
    def test_run_fingerprint(self):
        result = run_fingerprint(DOMAIN, timeout=2, active=False,
                                 context=fake_context())
        assert_well_formed(self, result,
                           ["technologies", "security_headers", "cookies",
                            "waf_cdn", "origin_ip_hints", "js_library_cves",
                            "login_panels"])
        # Security headers are recorded per header with a missing list.
        self.assertIn("Strict-Transport-Security",
                      result["security_headers"]["headers"])
        self.assertIsInstance(result["security_headers"]["missing"], list)
        # Origin-IP hints are evidence strings, never a claimed origin IP.
        self.assertTrue(result["origin_ip_hints"])
        self.assertTrue(all(isinstance(h, str) for h in result["origin_ip_hints"]))
        # Login panels probed, status recorded, no login attempted.
        self.assertEqual(len(result["login_panels"]), 8)
        self.assertTrue(all("url" in p and "status" in p
                            for p in result["login_panels"]))
        # No WAF claimed without evidence.
        self.assertIsInstance(result["waf_cdn"], list)

    def test_run_fingerprint_no_context(self):
        result = run_fingerprint(DOMAIN, timeout=2, context=None)
        assert_well_formed(self, result,
                           ["technologies", "security_headers", "cookies",
                            "waf_cdn", "origin_ip_hints", "js_library_cves",
                            "login_panels"])


class TestContent(unittest.TestCase):
    def test_run_content_passive(self):
        result = run_content(DOMAIN, timeout=2, active=False,
                             context=fake_context())
        assert_well_formed(self, result,
                           ["standard_files", "crawled_urls", "historical_urls",
                            "dir_bruteforce", "sensitive_files",
                            "debug_admin_paths", "backup_candidates",
                            "bypass_candidates", "recursive"])
        self.assertEqual(len(result["standard_files"]), 7)
        self.assertLessEqual(len(result["sensitive_files"]), 12)
        self.assertEqual(len(result["debug_admin_paths"]), 10)
        # Context crawled / archive URLs are reused when no CLI is installed.
        self.assertIn("https://example.invalid/about", result["crawled_urls"])
        self.assertIn("https://example.invalid/old-page", result["historical_urls"])
        # Passive mode must not brute-force.
        self.assertEqual(result["dir_bruteforce"]["status"], "skipped")
        self.assertIn("Active only", result["dir_bruteforce"]["note"])
        self.assertEqual(result["backup_candidates"]["status"], "skipped")
        self.assertTrue(result["backup_candidates"]["candidates"])
        self.assertEqual(result["recursive"]["status"], "skipped")

    def test_wordlist_has_at_least_40_entries(self):
        self.assertGreaterEqual(len(WORDLIST), 40)
        for word in ("admin", "login", "backup", "config", "test", "api", "v1"):
            self.assertIn(word, WORDLIST)

    def test_run_content_no_context(self):
        result = run_content(DOMAIN, timeout=2, active=False, context=None)
        assert_well_formed(self, result,
                           ["standard_files", "crawled_urls", "historical_urls",
                            "dir_bruteforce", "sensitive_files",
                            "debug_admin_paths", "backup_candidates",
                            "bypass_candidates", "recursive"])


class TestApiDiscovery(unittest.TestCase):
    def test_run_apidiscovery_passive(self):
        result = run_apidiscovery(DOMAIN, timeout=2, active=False,
                                  context=fake_context())
        assert_well_formed(self, result,
                           ["openapi_docs", "graphql", "api_versions",
                            "postman", "mobile_endpoints",
                            "websocket_endpoints"])
        # Context OpenAPI entry is reused.
        self.assertTrue(any(d["url"] == "https://example.invalid/openapi.json"
                            for d in result["openapi_docs"]))
        # GraphQL introspection POST is active-only.
        self.assertEqual(result["graphql"]["introspection"]["status"], "skipped")
        self.assertIn("Active only", result["graphql"]["introspection"]["note"])
        self.assertEqual(len(result["graphql"]["endpoints"]), 3)
        self.assertEqual(len(result["api_versions"]), 6)
        # No Postman URL in context: skipped, not invented.
        self.assertEqual(result["postman"]["status"], "skipped")
        # Mobile endpoints are always a manual note.
        self.assertEqual(result["mobile_endpoints"]["status"], "manual")
        # WebSocket URLs extracted from homepage_text.
        ws_urls = [w["url"] for w in result["websocket_endpoints"]]
        self.assertIn("ws://example.invalid/socket", ws_urls)
        self.assertIn("wss://example.invalid/live", ws_urls)

    def test_run_apidiscovery_no_context(self):
        result = run_apidiscovery(DOMAIN, timeout=2, active=False, context=None)
        assert_well_formed(self, result,
                           ["openapi_docs", "graphql", "api_versions",
                            "postman", "mobile_endpoints",
                            "websocket_endpoints"])
        self.assertEqual(result["websocket_endpoints"], [])


if __name__ == "__main__":
    unittest.main()
