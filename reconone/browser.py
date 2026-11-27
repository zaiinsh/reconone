"""Optional browser rendering. Core recon works fully without a browser.

1.2.0: a browser timeout (slow page / Playwright timeout) and a missing
browser are both reported distinctly and never crash the run; --browser
stays strictly optional and off by default.
"""
import shutil
import subprocess

from .jsapi import extract_endpoints, extract_params
from .utils import esc


def detect_browser():
    """Return (engine, detail) or (None, reason). No install is attempted."""
    try:
        import playwright  # noqa: F401
        return "playwright", "Playwright Python package is installed"
    except Exception:
        pass
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        path = shutil.which(name)
        if path:
            return "chromium", "Headless Chromium binary found at %s" % path
    return None, "Playwright and headless Chromium were not found"


def _run_playwright(url, timeout):
    from playwright.sync_api import sync_playwright
    network_urls = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.on("request", lambda request: network_urls.append(request.url))
            page.goto(url, timeout=timeout * 1000, wait_until="networkidle")
            page.wait_for_timeout(2000)
            rendered = page.content()
            title = page.title()
        finally:
            browser.close()
    return network_urls, rendered, title


def _run_chromium_dump_dom(binary, url, timeout):
    cmd = [binary, "--headless=new", "--disable-gpu", "--no-sandbox",
           "--virtual-time-budget=8000", "--dump-dom", url]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
    return proc.stdout or ""


def run_browser(domain, url, timeout=30):
    """Render the page in a headless browser when one is available. Never crashes the run."""
    engine, detail = detect_browser()
    if engine is None:
        return {"status": "skipped", "engine": None, "error": None,
                "note": "Browser rendering skipped: %s. Install Playwright (pip install playwright && playwright install chromium) or a Chromium binary, then re-run with --browser. Static recon was used instead." % detail,
                "network_calls": [], "dynamic_endpoints": {}, "params": {},
                "rendered_title": "", "url": url}
    network_urls = []
    rendered = ""
    title = ""
    try:
        if engine == "playwright":
            network_urls, rendered, title = _run_playwright(url, timeout)
        else:
            binary = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chrome")
            rendered = _run_chromium_dump_dom(binary, url, timeout)
            title = ""
    except subprocess.TimeoutExpired:
        return {"status": "failed", "engine": engine,
                "error": "browser timed out after %ss" % timeout,
                "note": "Browser rendering timed out after %ss on %s. Static recon was used instead." % (timeout, url),
                "network_calls": [], "dynamic_endpoints": {}, "params": {},
                "rendered_title": "", "url": url}
    except Exception as exc:
        name = type(exc).__name__
        if "Timeout" in name:
            return {"status": "failed", "engine": engine,
                    "error": "browser timed out after %ss: %s" % (timeout, str(exc)[:200]),
                    "note": "Browser rendering timed out after %ss. Static recon was used instead." % timeout,
                    "network_calls": [], "dynamic_endpoints": {}, "params": {},
                    "rendered_title": "", "url": url}
        return {"status": "failed", "engine": engine, "error": "%s: %s" % (name, str(exc)[:300]),
                "note": "Browser rendering failed with %s. Static recon was used instead." % engine,
                "network_calls": [], "dynamic_endpoints": {}, "params": {},
                "rendered_title": "", "url": url}
    if len(rendered) > 2000000:
        rendered = rendered[:2000000]
    endpoints = extract_endpoints(rendered)
    for net_url in network_urls:
        try:
            from urllib.parse import urlparse
            path = urlparse(net_url).path
            if path and len(path) > 1:
                endpoints[path] = endpoints.get(path, 0) + 1
        except Exception:
            continue
    return {"status": "ok", "engine": engine, "error": None,
            "note": "Browser rendering used %s (%s). %d network calls captured, %d dynamic endpoints found." % (
                engine, detail, len(network_urls), len(endpoints)),
            "network_calls": sorted(set(network_urls))[:200],
            "dynamic_endpoints": endpoints, "params": extract_params(list(endpoints.keys())),
            "rendered_title": title or "", "url": url}
