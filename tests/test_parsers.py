"""Basic tests for ReconOne core parsers, extractors, diff, AI skip, and browser skip."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconone.ai import find_ai_key, run_ai
from reconone.browser import detect_browser, run_browser
from reconone.coverage import run_coverage
from reconone.diff import compare_reports
from reconone.jsapi import extract_endpoints, extract_params, extract_secrets
from reconone.scope import parse_policy_text
from reconone.utils import clean_domain


class TestParsers(unittest.TestCase):
    def test_clean_domain(self):
        self.assertEqual(clean_domain("https://www.example.com/path"), "example.com")
        self.assertEqual(clean_domain("example.com"), "example.com")
        with self.assertRaises(ValueError):
            clean_domain("not-a-domain")

    def test_extract_endpoints(self):
        text = 'fetch("/api/users/123"); axios.get("/api/projects"); var x = "/static/app.js";'
        found = extract_endpoints(text)
        self.assertIn("/api/users/123", found)
        self.assertIn("/api/projects", found)

    def test_extract_params(self):
        params = extract_params(["/api/users?id=1&role=admin", "/api/users?id=2"])
        self.assertEqual(params.get("id"), 2)
        self.assertEqual(params.get("role"), 1)

    def test_extract_secrets_redacts_value(self):
        hits = extract_secrets('api_key = "sk_live_abcdefgh12345678"', "test.js")
        self.assertEqual(len(hits), 1)
        self.assertNotIn("sk_live_abcdefgh12345678", hits[0]["value"])
        self.assertIn("***", hits[0]["value"])

    def test_parse_policy_text(self):
        parsed = parse_policy_text("In scope: https://example.com\nOut of scope: admin panel\nSafe harbor: yes\nBounty: $500 - $5000, Critical", "test")
        self.assertTrue(parsed["safe_harbor"])
        self.assertIn("$500 - $5000", parsed["bounty_amounts"])
        self.assertTrue(parsed["in_scope"])
        self.assertTrue(parsed["out_of_scope"])

    def test_coverage_computed_from_real_data(self):
        coverage = run_coverage({"/api/users": 2}, {"id": 1},
                                {"ips": ["93.184.216.34"], "tls": {"ok": True}, "homepage": {"ok": True}, "subdomains": []},
                                {"crawled": ["https://example.com/"], "sitemap_urls": [], "archive_urls": []})
        self.assertEqual(coverage["endpoint_count"], 1)
        self.assertEqual(coverage["endpoint_coverage_percent"], 100.0)
        self.assertGreater(coverage["overall_coverage_percent"], 0)

    def test_diff_new_removed_unchanged(self):
        old = {"domain": "example.com", "generated_utc": "2026-01-01",
               "jsapi": {"endpoints": {"/api/a": 1, "/api/b": 1}, "params": {}},
               "assets": {"subdomains": ["a.example.com"], "ips": ["1.1.1.1"]},
               "leads": [{"title": "Lead A", "score": 50}]}
        new = {"domain": "example.com", "generated_utc": "2026-01-02",
               "jsapi": {"endpoints": {"/api/a": 1, "/api/c": 1}, "params": {}},
               "assets": {"subdomains": ["a.example.com", "b.example.com"], "ips": ["1.1.1.1"]},
               "leads": [{"title": "Lead A", "score": 60}, {"title": "Lead B", "score": 40}]}
        diff = compare_reports(old, new)
        self.assertEqual(diff["endpoints"]["new"], ["/api/c"])
        self.assertEqual(diff["endpoints"]["removed"], ["/api/b"])
        self.assertEqual(diff["subdomains"]["new"], ["b.example.com"])
        self.assertEqual(diff["leads"]["new"], ["Lead B"])
        self.assertEqual(len(diff["leads"]["changed"]), 1)

    def test_ai_skipped_without_key(self):
        import os
        for name in ("RECONONE_AI_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
            os.environ.pop(name, None)
        key, provider, source = find_ai_key({})
        self.assertIsNone(key)
        result = run_ai("example.com", [], {}, {}, config={})
        self.assertEqual(result["status"], "skipped")
        self.assertIn("no api key", result["note"].lower())

    def test_browser_detect_returns_tuple(self):
        engine, detail = detect_browser()
        self.assertTrue(engine is None or isinstance(engine, str))
        self.assertTrue(isinstance(detail, str))
        self.assertTrue(len(detail) > 0)


if __name__ == "__main__":
    unittest.main()
