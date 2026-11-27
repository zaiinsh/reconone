"""Tests for ReconOne Group C modules (sections 8, 9, 10, 11, 14).

Offline: no test requires network. Network-touching helpers are stubbed
where a module would otherwise fetch, and every assertion accepts a
partial status.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconone.jsanalysis import run_jsanalysis
from reconone.params import run_params
from reconone.authmap import run_authmap
from reconone.cloud import run_cloud
from reconone.monitor import run_monitor

FAKE_HOMEPAGE = """
<html><head><title>Example App</title></head><body>
<script>
fetch("/api/users?id=1");
var api_key = "sk_live_abcdefgh12345678";
var aws = "AKIAIOSFODNN7EXAMPLE";
if (user.role === "admin") { showAdminPanel(); }
if (featureFlag("betaSearch")) { enableBeta(); }
adminPanel();
</script>
<form action="/search" method="get">
  <input type="text" name="q">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="file" name="upload">
</form>
<form action="/login" method="post">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="hidden" name="next" value="/dashboard">
</form>
</body></html>
"""

FAKE_CONTEXT = {
    "homepage_text": FAKE_HOMEPAGE,
    "homepage_url": "https://example.com/",
    "js_text": 'fetch("/api/admin/users"); if (user.role === "admin") { adminPanel(); }',
    "jsapi": {"endpoints": {"/api/users": 1, "/api/projects": 1},
              "params": {"id": 1}},
    "assets": {"homepage": {"headers": {
        "Set-Cookie": "sessionid=abc; Secure; HttpOnly; SameSite=Lax",
        "X-Custom-Header": "yes",
        "Access-Control-Allow-Origin": "https://example.com",
        "Access-Control-Allow-Credentials": "true"}},
        "subdomains": ["a.example.com"]},
    "business": {"roles": ["admin", "user"],
                 "lifecycle_states": ["create", "share"]},
}


def _check_shape(test, result, keys):
    test.assertIsInstance(result, dict)
    test.assertIn(result["status"], ("ok", "partial", "skipped", "failed"))
    test.assertIsInstance(result["note"], str)
    test.assertTrue(result["note"])
    test.assertIsInstance(result["errors"], list)
    for key in keys:
        test.assertIn(key, result, "missing key %s" % key)


class TestJsanalysis(unittest.TestCase):
    def test_offline_inline_js(self):
        result = run_jsanalysis("example.com", timeout=2, context=FAKE_CONTEXT)
        _check_shape(self, result, ["js_files", "source_maps", "hidden_endpoints",
                                     "routes", "params", "secret_hits", "role_checks",
                                     "feature_flags", "hidden_admin_functions"])
        # /api/admin/users is in the JS but not in the visible jsapi set.
        self.assertIn("/api/admin/users", result["hidden_endpoints"])
        self.assertIn("id", result["params"])
        # Secrets are redacted, never the raw value.
        for hit in result["secret_hits"]:
            self.assertNotIn("sk_live_abcdefgh12345678", str(hit))
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", str(hit))
        self.assertTrue(any("AKIA" in str(h) or "aws" in str(h).lower()
                            for h in result["secret_hits"]) or result["secret_hits"])
        self.assertTrue(result["role_checks"])
        self.assertTrue(result["feature_flags"])
        self.assertTrue(result["hidden_admin_functions"])
        for item in result["role_checks"] + result["feature_flags"]:
            self.assertLessEqual(len(item["snippet"]), 120)

    def test_empty_context(self):
        result = run_jsanalysis("example.com", timeout=2, context=None)
        _check_shape(self, result, ["js_files", "hidden_endpoints", "secret_hits"])
        self.assertEqual(result["js_files"], [])


class TestParams(unittest.TestCase):
    def test_forms_and_params(self):
        result = run_params("example.com", timeout=2, context=FAKE_CONTEXT)
        _check_shape(self, result, ["hidden_params", "forms", "hidden_inputs",
                                     "cookies", "custom_headers",
                                     "upload_search_redirect_params",
                                     "input_points", "param_fuzz"])
        self.assertEqual(len(result["forms"]), 2)
        self.assertIn("csrf_token", [i["name"] for i in result["hidden_inputs"]])
        self.assertIn("sessionid", result["cookies"])
        self.assertTrue(any(h["name"] == "X-Custom-Header"
                            for h in result["custom_headers"]))
        self.assertTrue(any(p["name"] == "q" for p in result["hidden_params"]))
        kinds = {p["kind"] for p in result["upload_search_redirect_params"]}
        self.assertIn("search", kinds)
        self.assertIn("upload", kinds)
        self.assertIn("redirect_callback", kinds)
        for point in result["input_points"]:
            self.assertEqual(point["note"], "noted, not exploited")
        self.assertEqual(result["param_fuzz"]["status"], "skipped")

    def test_empty_context(self):
        result = run_params("example.com", timeout=2, context={})
        _check_shape(self, result, ["hidden_params", "forms", "input_points"])
        self.assertEqual(result["forms"], [])


class TestAuthmap(unittest.TestCase):
    def test_flows_roles_session(self):
        stub = {"ok": True, "status": 200, "url": "", "headers": {},
                "text": "<title>Login</title>", "content": b"", "error": None}
        with mock.patch("reconone.authmap.http_get", return_value=stub):
            result = run_authmap("example.com", timeout=2, context=FAKE_CONTEXT)
        _check_shape(self, result, ["auth_flows", "roles", "session", "business_flows"])
        self.assertEqual(len(result["auth_flows"]), 13)
        self.assertTrue(all(f["status"] == 200 for f in result["auth_flows"]))
        self.assertTrue(any(r["role"] == "admin" for r in result["roles"]))
        self.assertEqual(result["session"]["cookies"][0]["name"], "sessionid")
        self.assertTrue(result["session"]["cookies"][0]["secure"])
        self.assertTrue(result["session"]["cookies"][0]["httponly"])
        flows = {f["flow"]: f for f in result["business_flows"]}
        self.assertIn("registration", flows)
        self.assertEqual(flows["payments"]["note"], "not observed")

    def test_empty_context(self):
        stub = {"ok": False, "status": None, "url": "", "headers": {},
                "text": "", "content": b"", "error": "no network"}
        with mock.patch("reconone.authmap.http_get", return_value=stub):
            result = run_authmap("example.com", timeout=2, context=None)
        _check_shape(self, result, ["auth_flows", "roles", "session"])
        self.assertEqual(result["status"], "partial")


class TestCloud(unittest.TestCase):
    def test_buckets_and_services(self):
        stub = {"ok": True, "status": 404, "error": None}
        with mock.patch("reconone.cloud._head", return_value=stub):
            result = run_cloud("example.com", timeout=2, context=FAKE_CONTEXT)
        _check_shape(self, result, ["bucket_candidates", "cloud_ip_ranges",
                                     "third_party_services", "cors", "storage_links"])
        names = {c["name"] for c in result["bucket_candidates"]}
        self.assertLessEqual(len(names), 8)
        self.assertTrue(all(c["status"] == 404 for c in result["bucket_candidates"]))
        self.assertTrue(all(c["open"] is False for c in result["bucket_candidates"]))
        self.assertEqual(result["cloud_ip_ranges"]["status"], "manual")
        self.assertIn("aws", result["cloud_ip_ranges"]["urls"])
        self.assertEqual(result["cors"]["allow_origin"], "https://example.com")

    def test_storage_links_detected(self):
        ctx = dict(FAKE_CONTEXT)
        ctx["homepage_text"] = "see https://example.s3.amazonaws.com/file.txt and https://x.cloudfront.net/a.js"
        with mock.patch("reconone.cloud._head",
                        return_value={"ok": True, "status": 404, "error": None}):
            result = run_cloud("example.com", timeout=2, context=ctx)
        self.assertEqual(len(result["storage_links"]), 2)


class TestMonitor(unittest.TestCase):
    def test_pipeline_and_history(self):
        ctx = {"module_status": {"scope": "ok", "assets": "partial"},
               "jsapi": {"endpoints": {"/api/a": 1}},
               "assets": {"subdomains": ["a.example.com"]},
               "leads": [{"title": "L1"}],
               "coverage": {"overall_coverage_percent": 50.0},
               "output_folder": "/tmp/out", "report_path": "/tmp/out/report.json"}
        result = run_monitor("example.com", context=ctx)
        _check_shape(self, result, ["pipeline", "run_history", "alerts",
                                     "alert_rules", "frameworks"])
        self.assertEqual(result["pipeline"][0], {"step": "scope", "status": "ok"})
        self.assertEqual(result["run_history"]["endpoints"], 1)
        self.assertEqual(result["run_history"]["subdomains"], 1)
        self.assertEqual(result["run_history"]["leads"], 1)
        self.assertEqual(result["alerts"], [])
        self.assertIn("No previous run to compare", result["note"])
        self.assertEqual(result["frameworks"]["status"], "manual")

    def test_alerts_from_diff(self):
        diff = {"subdomains": {"new": ["b.example.com"], "removed": [], "unchanged": []},
                "endpoints": {"new": ["/api/new"], "removed": [], "unchanged": []},
                "ips": {"new": [], "removed": [], "unchanged": []},
                "leads": {"new": [], "removed": [], "changed": [{"title": "L1", "old_score": 1, "new_score": 2}]}}
        result = run_monitor("example.com", context={"diff": diff})
        self.assertEqual(len(result["alerts"]), 3)
        types = {a["type"] for a in result["alerts"]}
        self.assertEqual(types, {"new subdomain", "new endpoint", "changed page"})
        self.assertTrue(all("severity" in a for a in result["alerts"]))

    def test_default_pipeline_no_context(self):
        result = run_monitor("example.com", context=None)
        _check_shape(self, result, ["pipeline", "run_history", "alerts"])
        self.assertGreater(len(result["pipeline"]), 5)


if __name__ == "__main__":
    unittest.main()
