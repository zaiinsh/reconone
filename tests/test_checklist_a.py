"""Tests for Group A modules: passive, subdomains, emaildns, expand.
Structure-only assertions; no live network required (http_get / DNS mocked)."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconone import passive, subdomains, emaildns, expand

FAILED_HTTP = {"ok": False, "status": None, "url": "", "headers": {},
               "text": "", "content": b"", "error": "mocked offline"}
FAILED_DNS = {"ok": False, "ips": [], "error": "mocked offline"}

FAKE_CONTEXT = {
    "assets": {"subdomains": ["api.example.com", "www.example.com"],
               "ips": ["93.184.216.34"],
               "tls": {"sans": ["example.com", "www.example.com", "other.example.org"],
                       "subject": "Example Inc", "issuer": "Example CA"}},
    "homepage_text": "<html><head><title>Example</title></head><body>Built with React on AWS. UA-12345678-1 G-ABCDEF1234</body></html>",
    "homepage_url": "https://example.com/",
    "config": {},
    "api_keys": {},
}


class TestPassive(unittest.TestCase):
    def test_passive_structure_offline(self):
        with mock.patch.object(passive, "http_get", return_value=FAILED_HTTP), \
             mock.patch.object(passive, "resolve_host", return_value=FAILED_DNS), \
             mock.patch("shutil.which", return_value=None):
            result = passive.run_passive("example.com", context=FAKE_CONTEXT)
        self.assertIsInstance(result, dict)
        for key in ("whois", "asn", "ip_ranges", "ct_subdomains", "dork_queries",
                    "scanners", "archive_urls", "code_leak_search", "public_docs",
                    "tech_hints", "breach_data", "status", "note", "errors"):
            self.assertIn(key, result, "missing key %s" % key)
        self.assertIn(result["status"], ("ok", "partial", "skipped", "failed"))
        self.assertIsInstance(result["note"], str)
        self.assertIsInstance(result["errors"], list)
        # Reused context subdomains, no network needed for CT.
        self.assertIn("api.example.com", result["ct_subdomains"])
        self.assertGreaterEqual(len(result["dork_queries"]), 12)
        self.assertIn("site:example.com", result["dork_queries"][0])
        self.assertEqual(result["breach_data"]["status"], "skipped")
        self.assertIn("off by default", result["breach_data"]["note"])
        self.assertIn("no key configured", result["scanners"]["note"])
        self.assertIn("react", result["tech_hints"])

    def test_passive_breach_gate_requires_explicit_config(self):
        ctx = dict(FAKE_CONTEXT)
        ctx["config"] = {"breach_check": True}
        with mock.patch.object(passive, "http_get", return_value=FAILED_HTTP), \
             mock.patch.object(passive, "resolve_host", return_value=FAILED_DNS), \
             mock.patch("shutil.which", return_value=None):
            result = passive.run_passive("example.com", context=ctx)
        self.assertEqual(result["breach_data"]["status"], "skipped")
        self.assertNotIn("credential", result["breach_data"]["note"].lower().replace("credentials were", "x"))


class TestSubdomains(unittest.TestCase):
    def test_subdomains_passive_only(self):
        with mock.patch.object(subdomains, "_dns_query", return_value=[]), \
             mock.patch.object(subdomains, "_resolve", return_value=[]), \
             mock.patch.object(subdomains, "resolve_host", return_value=FAILED_DNS), \
             mock.patch("shutil.which", return_value=None):
            result = subdomains.run_subdomains("example.com", active=False, context=FAKE_CONTEXT)
        self.assertIsInstance(result, dict)
        for key in ("subdomains", "sources", "dns_bruteforce", "permutations",
                    "recursive", "reverse_dns", "zone_transfer", "vhost_bruteforce",
                    "dns_records", "takeover_candidates", "status", "note", "errors"):
            self.assertIn(key, result, "missing key %s" % key)
        self.assertIn(result["status"], ("ok", "partial", "skipped", "failed"))
        self.assertIn("api.example.com", result["subdomains"])
        self.assertEqual(result["subdomains"], sorted(set(result["subdomains"])))
        self.assertEqual(result["dns_bruteforce"]["status"], "skipped")
        self.assertIn("Active only", result["dns_bruteforce"]["note"])
        self.assertEqual(result["zone_transfer"]["status"], "skipped")
        self.assertEqual(result["vhost_bruteforce"]["status"], "skipped")
        self.assertLessEqual(len(result["permutations"]["generated"]), 100)
        self.assertGreater(len(result["permutations"]["generated"]), 0)
        self.assertEqual(result["permutations"]["resolved"], [])

    def test_wordlist_has_at_least_60_labels(self):
        self.assertGreaterEqual(len(subdomains.WORDLIST), 60)
        for label in ("www", "api", "app", "admin", "mail", "dev", "staging", "vpn", "git", "jira"):
            self.assertIn(label, subdomains.WORDLIST)


class TestEmailDns(unittest.TestCase):
    def test_emaildns_structure_offline(self):
        with mock.patch.object(emaildns, "_dns_query", return_value=[]), \
             mock.patch.object(emaildns, "resolve_host", return_value=FAILED_DNS):
            result = emaildns.run_emaildns("example.com", context=FAKE_CONTEXT)
        self.assertIsInstance(result, dict)
        for key in ("spf", "dkim", "dmarc", "mx", "mail_subdomains", "status", "note", "errors"):
            self.assertIn(key, result, "missing key %s" % key)
        self.assertIn(result["status"], ("ok", "partial", "skipped", "failed"))
        self.assertEqual(result["spf"]["status"], "missing")
        self.assertEqual(result["dmarc"]["status"], "missing")
        self.assertEqual(len(result["mail_subdomains"]["results"]), len(emaildns.MAIL_LABELS))
        self.assertTrue(all(not r["live"] for r in result["mail_subdomains"]["results"]))

    def test_spf_dmarc_parsing(self):
        spf = emaildns._parse_spf(["v=spf1 include:_spf.google.com -all"])
        self.assertEqual(spf["status"], "ok")
        self.assertIn("_spf.google.com", spf["includes"])
        dmarc = emaildns._parse_dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"])
        self.assertEqual(dmarc["policy"], "reject")
        self.assertEqual(dmarc["status"], "ok")


class TestExpand(unittest.TestCase):
    def test_expand_structure_offline(self):
        with mock.patch.object(expand, "http_get", return_value=FAILED_HTTP), \
             mock.patch.object(expand, "resolve_host", return_value=FAILED_DNS):
            result = expand.run_expand("example.com", context=FAKE_CONTEXT)
        self.assertIsInstance(result, dict)
        for key in ("related_domains", "other_tlds", "analytics_ids",
                    "favicon_hash", "acquisitions", "status", "note", "errors"):
            self.assertIn(key, result, "missing key %s" % key)
        self.assertIn(result["status"], ("ok", "partial", "skipped", "failed"))
        self.assertIn("other.example.org", result["related_domains"]["domains"])
        self.assertLessEqual(len(result["other_tlds"]["results"]), 12)
        self.assertIn("UA-12345678-1", result["analytics_ids"]["ids"])
        self.assertEqual(result["acquisitions"]["status"], "manual")
        self.assertIn("no automated source was queried", result["acquisitions"]["note"])


if __name__ == "__main__":
    unittest.main()
