"""Tests for ReconOne 1.2.0: tool checks, parallel archives, retry/timeout
fallbacks, AI timeout/invalid-key handling, browser timeout handling.
No live network; everything is mocked or offline."""
import io
import os
import ssl
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import requests

from reconone import ai as ai_mod
from reconone import browser as browser_mod
from reconone import passive
from reconone.assets import _tls_info
from reconone.cli import main as cli_main
from reconone.config import DEFAULTS, load_config
from reconone.tools import check_tools, format_tools_table, install_tools
from reconone.utils import RateLimiter, http_get_with_retry

FAILED_HTTP = {"ok": False, "status": None, "url": "", "headers": {},
               "text": "", "content": b"", "error": "mocked offline"}


class TestCheckTools(unittest.TestCase):
    def test_check_tools_structure(self):
        status = check_tools()
        names = [t["name"] for t in status["tools"]]
        for expected in ("subfinder", "amass", "httpx", "naabu", "nmap",
                         "katana", "gau", "ffuf", "whatweb", "wafw00f",
                         "arjun", "x8", "playwright"):
            self.assertIn(expected, names)
        self.assertEqual(sorted(status["installed"] + status["missing"]),
                         sorted(names))
        self.assertTrue(set(status["installed"]).isdisjoint(status["missing"]))
        for tool in status["tools"]:
            self.assertIn("installed", tool)
            self.assertIn("purpose", tool)
            self.assertIn("install", tool)
        table = format_tools_table(status)
        self.assertIn(status["summary"], table)
        self.assertIn("subfinder", table)

    def test_install_tools_dry_run_installs_nothing(self):
        status = check_tools()
        self.assertTrue(status["missing"], "expected at least one missing tool in this VM")
        result = install_tools(names=[status["missing"][0]], dry_run=True)
        self.assertEqual(len(result["results"]), 1)
        self.assertEqual(result["results"][0]["status"], "dry-run")
        # Dry run must not have installed it.
        self.assertIn(status["missing"][0], check_tools()["missing"])

    def test_cli_check_tools_exits_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--check-tools"])
        self.assertEqual(code, 0)
        self.assertIn("subfinder", buf.getvalue())

    def test_cli_install_tools_dry_run_exits_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--install-tools", "--install-tools-dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("dry-run", buf.getvalue().lower())


class TestRetryAndTimeouts(unittest.TestCase):
    def test_retry_once_on_timeout_then_succeeds(self):
        calls = []

        def flaky(url, timeout=None, limiter=None, session=None):
            calls.append(url)
            if len(calls) == 1:
                return {"ok": False, "status": None, "url": url, "headers": {},
                        "text": "", "content": b"", "error": "timeout after 8s"}
            return {"ok": True, "status": 200, "url": url, "headers": {},
                    "text": "ok", "content": b"ok", "error": None}

        result = http_get_with_retry("https://example.com/", timeout=8, retries=1,
                                     backoff=0, _get=flaky)
        self.assertTrue(result["ok"])
        self.assertEqual(result["attempts"], 2)
        self.assertTrue(result["retried"])

    def test_no_retry_on_http_error(self):
        def http500(url, timeout=None, limiter=None, session=None):
            return {"ok": False, "status": 500, "url": url, "headers": {},
                    "text": "", "content": b"", "error": "HTTP 500"}

        result = http_get_with_retry("https://example.com/", timeout=8, retries=1,
                                     backoff=0, _get=http500)
        self.assertEqual(result["attempts"], 1)
        self.assertFalse(result["retried"])

    def test_archives_parallel_offline(self):
        with mock.patch.object(passive, "http_get", return_value=FAILED_HTTP):
            result = passive._archives("example.com", timeout=8, limiter=None, errors=[])
        self.assertEqual(result["archive_urls"], [])
        for source in ("wayback", "commoncrawl", "urlscan", "otx"):
            self.assertIn(source, result["sources"])

    def test_config_defaults_1_2(self):
        self.assertEqual(DEFAULTS["timeout"], 8)
        self.assertEqual(DEFAULTS["parallel_workers"], 6)
        config, _source, _warnings = load_config()
        self.assertEqual(config["timeout"], 8)
        self.assertEqual(config["parallel_workers"], 6)

    def test_rate_limiter_thread_safe(self):
        import threading
        limiter = RateLimiter(0.05)
        errors = []

        def work():
            try:
                for _ in range(5):
                    limiter.wait()
            except Exception as exc:  # noqa: BLE001 - test must surface it
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_rate_limiter_is_per_host(self):
        import time as _time
        limiter = RateLimiter(0.5)
        start = _time.monotonic()
        limiter.wait("a.example.com")
        limiter.wait("b.example.com")  # different host: no delay
        self.assertLess(_time.monotonic() - start, 0.4)
        limiter.wait("a.example.com")  # same host again: must stagger
        self.assertGreaterEqual(_time.monotonic() - start, 0.4)

    def test_tls_reports_both_failures_honestly(self):
        env = {k: v for k, v in os.environ.items()
               if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("socket.create_connection",
                        side_effect=ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")):
            result = _tls_info("example.com", timeout=2)
        self.assertFalse(result["ok"])
        self.assertIn("direct TLS failed", result["error"])
        self.assertIn("proxy-CONNECT", result["error"])


class TestAiAndBrowserFailures(unittest.TestCase):
    def test_ai_timeout_is_reported_not_raised(self):
        with mock.patch.object(requests, "post",
                               side_effect=requests.exceptions.Timeout("timed out")):
            result = ai_mod.run_ai("example.com", [], {}, {}, config={},
                                   cli_key="sk-test", timeout=5)
        self.assertEqual(result["status"], "failed")
        self.assertIn("timed out", result["error"])

    def test_ai_invalid_key_is_reported_distinctly(self):
        resp = mock.Mock()
        resp.status_code = 401
        resp.text = "Incorrect API key provided"
        with mock.patch.object(requests, "post", return_value=resp):
            result = ai_mod.run_ai("example.com", [], {}, {}, config={},
                                   cli_key="sk-bad", timeout=5)
        self.assertEqual(result["status"], "failed")
        self.assertIn("401", result["error"])
        self.assertIn("invalid", result["error"].lower())

    def test_browser_timeout_is_reported_not_raised(self):
        with mock.patch.object(browser_mod, "detect_browser",
                               return_value=("playwright", "Playwright installed")), \
             mock.patch.object(browser_mod, "_run_playwright",
                               side_effect=TimeoutError("page load timed out")):
            result = browser_mod.run_browser("example.com", "https://example.com/", timeout=5)
        self.assertEqual(result["status"], "failed")
        self.assertIn("timed out", result["note"].lower())


class TestCtUnionAndLivehosts(unittest.TestCase):
    def test_ct_union_merges_sources(self):
        import json as _json
        from reconone import assets as assets_mod

        def fake_retry(url, timeout=None, limiter=None, retries=1, _get=None):
            if "crt.sh" in url:
                return {"ok": False, "status": 404, "url": url, "headers": {},
                        "text": "", "content": b"", "error": "HTTP 404"}
            if "certspotter" in url:
                return {"ok": True, "status": 200, "url": url, "headers": {},
                        "text": _json.dumps([{"dns_names": ["example.com", "www.example.com"]}]),
                        "content": b"", "error": None}
            return {"ok": True, "status": 200, "url": url, "headers": {},
                    "text": _json.dumps({"FDNS_A": {"m.example.com": ["1.2.3.4"]}}),
                    "content": b"", "error": None}

        errors = []
        with mock.patch.object(assets_mod, "http_get_with_retry", side_effect=fake_retry):
            names, source = assets_mod._ct_subdomains("example.com", 8, None, errors)
        self.assertIn("www.example.com", names)
        self.assertIn("m.example.com", names)  # only BufferOver had this one
        self.assertIn("CertSpotter", source)
        self.assertIn("BufferOver", source)

    def test_archive_hosts_merge(self):
        from reconone.cli import _archive_hosts_from_urls
        hosts = _archive_hosts_from_urls(
            [["https://a.example.com/x", "https://other.example.com:/y",
              "https://evil.com/z", "https://*.example.com/w",
              "https://www.example.com/"]], "example.com")
        self.assertIn("a.example.com", hosts)
        self.assertIn("www.example.com", hosts)
        self.assertNotIn("evil.com", hosts)
        self.assertNotIn("other.example.com:", hosts)
        self.assertNotIn("*.example.com", hosts)

    def test_livehosts_parallel_offline(self):
        from reconone import livehosts as lh_mod
        ctx = {"assets": {"subdomains": ["www.example.com", "api.example.com"]},
               "homepage_url": "https://example.com/"}
        with mock.patch.object(lh_mod, "http_get", return_value=FAILED_HTTP):
            result = lh_mod.run_livehosts("example.com", timeout=2, context=ctx)
        hosts = [h["host"] for h in result["live_hosts"]]
        self.assertEqual(hosts, ["example.com", "www.example.com", "api.example.com"])
        self.assertEqual(result["port_scan"]["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
