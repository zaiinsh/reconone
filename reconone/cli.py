"""Polished CLI for ReconOne. One command, one target, full passive recon.

1.2.0: independent passive modules run in parallel (ThreadPoolExecutor,
default 6 workers, config `parallel_workers`); one HTTP session is
reused per thread; dead sources fail fast at 8s with one retry.
Active brute-force inside modules stays sequential, rate-limited
and capped. --check-tools / --install-tools manage optional tools.
"""
import argparse
import copy
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from .ai import apply_ai_enrichment, run_ai
from .apidiscovery import run_apidiscovery
from .assets import run_assets
from .authmap import run_authmap
from .browser import run_browser
from .business import run_business
from .cloud import run_cloud
from .content import run_content
from .diff import compare_reports, load_report, write_diff_outputs
from .config import load_config, env_api_keys, sample_config_text
from .coverage import run_coverage
from .duplicates import run_duplicates
from .emaildns import run_emaildns
from .expand import run_expand
from .fingerprint import run_fingerprint
from .jsanalysis import run_jsanalysis
from .jsapi import run_jsapi
from .livehosts import run_livehosts
from .monitor import run_monitor
from .params import run_params
from .passive import run_passive
from .subdomains import run_subdomains
from .pdfgen import build_pdf
from .ranking import run_ranking
from .report import write_outputs
from .scope import run_scope
from .tools import check_tools, format_tools_table, install_tools
from .urls import run_urls
from .utils import RateLimiter, clean_domain, colour, setup_logger


def _default_output(domain):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Path.cwd() / ("reconone-output-%s-%s" % (domain, stamp))


def _print(msg, name=None, enabled=True):
    if name:
        print(colour(msg, name, enabled))
    else:
        print(msg)


def _module_status(ok, note, elapsed=None):
    status = {"status": "ok" if ok else "partial", "note": note}
    if elapsed is not None:
        status["elapsed_seconds"] = round(float(elapsed), 1)
    return status


def _archive_hosts_from_urls(url_lists, domain):
    """In-scope hostnames observed in archive URLs (urlscan/OTX).

    Only syntactically valid DNS names that are the domain or a
    subdomain of it; ports, wildcards and junk are dropped. These are
    observed hostnames from public archive data, never invented.
    """
    valid = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
    hosts = set()
    for url_list in url_lists:
        for item in url_list or []:
            try:
                host = urlparse(str(item)).netloc.lower().split(":")[0].strip()
            except Exception:
                continue
            if host and (host == domain or host.endswith("." + domain)) and valid.match(host):
                hosts.add(host)
    return hosts


def _load_cache(output_dir):
    cache_path = Path(output_dir) / ".reconone-cache.json"
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_cache(output_dir, cache):
    try:
        cache_path = Path(output_dir) / ".reconone-cache.json"
        cache_path.write_text(json.dumps(cache, indent=2, default=str), encoding="utf-8")
    except Exception:
        pass


def build_parser():
    parser = argparse.ArgumentParser(
        prog="reconone",
        description="ReconOne: deep passive recon, first step of a professional pentest. Input is only a target domain or program URL. No login, no API key, no browser required.")
    parser.add_argument("target", nargs="?", help="Target domain or program URL, for example example.com")
    parser.add_argument("--output", "-o", default=None, help="Output folder. Default is ./reconone-output-<domain>-<timestamp>")
    parser.add_argument("--depth", type=int, default=None, help="Crawl depth, 0 to 3. Default 2.")
    parser.add_argument("--timeout", type=int, default=None, help="HTTP timeout in seconds. Default 8 (one short retry on timeout).")
    parser.add_argument("--workers", type=int, default=None, help="Parallel workers for independent passive modules. Default 6 (config parallel_workers).")
    parser.add_argument("--rate-limit", type=float, default=None, dest="rate_limit", help="Minimum seconds between requests to the same host. Default 0.2.")
    parser.add_argument("--policy", default=None, help="Program policy URL, file path, or inline text. Optional.")
    parser.add_argument("--config", default=None, help="Path to a JSON config file. Optional, defaults are used without it.")
    parser.add_argument("--init-config", action="store_true", help="Write a sample reconone.json in the current folder and exit.")
    parser.add_argument("--browser", action="store_true", help="Optional: render the homepage in a headless browser (Playwright or Chromium) and capture dynamic network calls. Skipped gracefully if no browser is installed.")
    parser.add_argument("--ai", action="store_true", help="Optional: use AI to re-rank leads, explain business logic, and draft repro steps. Needs an AI key in env or config; skipped gracefully without one.")
    parser.add_argument("--ai-key", default=None, help="Optional AI API key for --ai. Prefer env RECONONE_AI_KEY or OPENAI_API_KEY so the key is not in shell history.")
    parser.add_argument("--ai-provider", default=None, choices=["openai", "anthropic"], help="AI provider for --ai. Default openai.")
    parser.add_argument("--ai-model", default=None, help="AI model for --ai. Default gpt-4o-mini (openai) or claude-3-5-sonnet-20241022 (anthropic).")
    parser.add_argument("--diff", nargs=2, default=None, metavar=("OLD", "NEW"), help="Compare two runs: two output folders or two report.json files. Example: reconone --diff run1 run2")
    parser.add_argument("--diff-against", default=None, metavar="OLD", help="Optional: after a normal run, compare this run against an older output folder or report.json and include the diff in the report.")
    parser.add_argument("--no-colour", action="store_true", help="Disable coloured output.")
    parser.add_argument("--resume", action="store_true", help="Reuse finished modules from the cache in the output folder instead of redoing them.")
    parser.add_argument("--fresh", action="store_true", help="Ignore any cache and run every module again.")
    parser.add_argument("--active", action="store_true", help="Enable active checks (port scan, DNS brute-force, directory/file brute-force, vhost brute-force, GraphQL introspection, takeover probes). Default is passive only. Active checks are in-scope only, rate-limited, and capped; never use --active on a target you are not authorised to test.")
    parser.add_argument("--api-key", default=None, help="Optional API key. Not required; only stored in memory for this run if given.")
    parser.add_argument("--check-tools", action="store_true", help="List optional external tools (subfinder, amass, httpx, naabu, nmap, katana, gau, ffuf, whatweb, wafw00f, Arjun, x8, Playwright) as installed or missing, then exit. Nothing is installed.")
    parser.add_argument("--install-tools", action="store_true", help="Attempt to install the missing optional external tools (apt / go / pip, as appropriate for Linux), then exit. Only runs when you pass this flag; a normal recon run never installs anything.")
    parser.add_argument("--install-tools-dry-run", action="store_true", help="With --install-tools, only show the install commands that would run, without running them.")
    parser.add_argument("--version", "-v", action="store_true", help="Show the ReconOne version and exit.")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print("ReconOne %s" % __version__)
        return 0
    if args.check_tools:
        print(format_tools_table(check_tools()))
        return 0
    if args.install_tools:
        print("ReconOne %s: installing missing optional tools (explicit --install-tools)." % __version__)
        print("A normal recon run never installs anything. Failures are reported per tool below.")
        result = install_tools(dry_run=bool(args.install_tools_dry_run))
        for item in result["results"]:
            print("[%s] %s: %s" % (item["status"], item["name"], item["detail"]))
            for attempt in item.get("attempts", []):
                print("    %s (%s): %s" % (attempt["method"], attempt["status"], attempt["detail"][:300]))
        print(result["summary"])
        if not args.install_tools_dry_run:
            print("Re-check with: reconone --check-tools")
        return 0
    if args.init_config:
        Path("reconone.json").write_text(sample_config_text(), encoding="utf-8")
        print("Wrote reconone.json with defaults. Edit it and re-run reconone.")
        return 0
    if args.diff:
        old, old_error = load_report(args.diff[0])
        if old_error:
            print("Error: %s" % old_error, file=sys.stderr)
            return 2
        new, new_error = load_report(args.diff[1])
        if new_error:
            print("Error: %s" % new_error, file=sys.stderr)
            return 2
        diff = compare_reports(old, new)
        output_dir = Path(args.output) if args.output else Path.cwd() / ("reconone-diff-%s" % datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
        write_diff_outputs(diff, output_dir)
        summary = diff["summary"]
        print("Diff: %s (%s) -> %s (%s)" % (diff["old_domain"], diff["old_generated"], diff["new_domain"], diff["new_generated"]))
        print("New endpoints: %s | Removed endpoints: %s | New subdomains: %s | Removed subdomains: %s" % (
            summary["new_endpoints"], summary["removed_endpoints"], summary["new_subdomains"], summary["removed_subdomains"]))
        print("New leads: %s | Removed leads: %s | Changed leads: %s" % (
            summary["new_leads"], summary["removed_leads"], summary["changed_leads"]))
        print("Diff report: %s" % (output_dir / "diff.md"))
        return 0
    if not args.target:
        parser.print_help()
        print("\nError: a target is required. Example: reconone example.com", file=sys.stderr)
        return 2
    try:
        domain = clean_domain(args.target)
    except ValueError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        print("Example: reconone example.com", file=sys.stderr)
        return 2
    overrides = {}
    if args.depth is not None:
        overrides["depth"] = args.depth
    if args.timeout is not None:
        overrides["timeout"] = args.timeout
    if args.rate_limit is not None:
        overrides["rate_limit_seconds"] = args.rate_limit
    if args.workers is not None:
        overrides["parallel_workers"] = args.workers
    if args.browser:
        overrides["browser"] = True
    config, config_source, config_warnings = load_config(args.config, overrides)
    use_colour = config.get("colour", True) and not args.no_colour
    output_dir = Path(args.output) if args.output else _default_output(domain)
    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "reconone.log"
    logger = setup_logger(log_path)
    logger.info("ReconOne %s started for %s, config: %s", __version__, domain, config_source)
    for warning in config_warnings:
        logger.warning(warning)
        _print("Warning: %s" % warning, "yellow", use_colour)
    if args.browser:
        _print("Note: --browser set. Browser rendering will be tried after the static pass, and skipped gracefully if no browser is installed.", "yellow", use_colour)
        logger.info("Browser flag set")
    if args.ai:
        _print("Note: --ai set. AI enrichment will be tried after ranking, and skipped gracefully if no AI key is set.", "yellow", use_colour)
        logger.info("AI flag set")
    if args.active:
        _print("Note: --active set. Active checks (port scan, DNS/dir/vhost brute-force, GraphQL introspection, takeover probes) will run, in-scope only, rate-limited and capped.", "yellow", use_colour)
        logger.info("Active flag set")
    else:
        _print("Passive only (default). Active checks are off; run with --active to enable them.", "grey", use_colour)
    api_keys = env_api_keys()
    if args.api_key:
        api_keys["CLI_API_KEY"] = args.api_key
    if api_keys:
        logger.info("Optional API keys present: %s (values not logged)", ", ".join(api_keys.keys()))
    started = time.time()
    _print("ReconOne %s - target %s" % (__version__, domain), "cyan", use_colour)
    _print("Output: %s" % output_dir, None, use_colour)
    _print("Config: %s" % config_source, "grey", use_colour)
    limiter = RateLimiter(config["rate_limit_seconds"])
    timeout = config["timeout"]
    cache = {}
    if args.resume and not args.fresh:
        cache = _load_cache(output_dir)
        if cache:
            _print("Resume: reusing %d cached module(s) from %s" % (len(cache), output_dir / ".reconone-cache.json"), "grey", use_colour)
    module_status = {}
    _state_lock = threading.Lock()

    def run_or_reuse(name, func):
        with _state_lock:
            if name in cache and isinstance(cache[name], dict):
                _print("[cached] %s" % name, "grey", use_colour)
                logger.info("Module %s reused from cache", name)
                module_status[name] = _module_status(True, "reused from cache")
                return cache[name]
        _print("[run] %s..." % name, None, use_colour)
        _t0 = time.time()
        try:
            result = func()
        except Exception as exc:
            logger.exception("Module %s failed", name)
            result = {"status": "failed", "error": "%s: %s" % (type(exc).__name__, str(exc)[:300])}
            with _state_lock:
                module_status[name] = _module_status(False, "failed: %s" % result["error"], time.time() - _t0)
            return result
        _elapsed = time.time() - _t0
        with _state_lock:
            cache[name] = result
            _save_cache(output_dir, cache)
            status = result.get("status", "ok") if isinstance(result, dict) else "ok"
            module_status[name] = _module_status(status == "ok", "completed (%s)" % status if status != "ok" else "completed", _elapsed)
        if status != "ok":
            detail = result.get("note") or result.get("errors") or result.get("error") or status
            _print("[partial] %s: %s" % (name, detail), "yellow", use_colour)
        return result

    def run_many(items):
        """Run independent modules in parallel and return {name: result}.

        Only modules with no dependency on each other go through here.
        Active brute-force loops *inside* a module stay sequential,
        rate-limited and capped; parallelism is between modules only.
        """
        workers = max(1, min(len(items), int(config.get("parallel_workers", 6)) or 6))
        results = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(run_or_reuse, name, func): name for name, func in items}
            for fut in as_completed(futs):
                results[futs[fut]] = fut.result()
        return results

    # Phase 1: scope and assets are independent of each other.
    _phase1 = run_many([
        ("scope", lambda: run_scope(domain, args.policy, timeout=timeout, limiter=limiter)),
        ("assets", lambda: run_assets(domain, timeout=timeout, limiter=limiter)),
    ])
    scope = _phase1["scope"]
    assets = _phase1["assets"]
    # jsapi needs homepage text; if assets failed, use an empty homepage gracefully.
    homepage_text = ""
    homepage_url = "https://" + domain + "/"
    if isinstance(assets, dict) and assets.get("homepage", {}).get("ok"):
        # Re-fetch is avoided: use the homepage from assets by reusing its URL only;
        # the text itself is fetched again inside jsapi from linked JS, and the
        # homepage HTML is fetched once here for link extraction.
        from .utils import http_get
        home = http_get(homepage_url, timeout=timeout, limiter=limiter)
        homepage_text = home["text"] if home["ok"] else ""
        homepage_url = home["url"] if home["ok"] else homepage_url
    jsapi = run_or_reuse("jsapi", lambda: run_jsapi(domain, homepage_text, homepage_url, timeout=timeout, limiter=limiter,
                                                    max_js_files=config["max_js_files"], max_js_bytes=config["max_js_bytes"]))
    browser_result = {"status": "skipped", "engine": None, "error": None,
                      "note": "Browser rendering not requested. Run with --browser to try it.",
                      "network_calls": [], "dynamic_endpoints": {}, "params": {},
                      "rendered_title": "", "url": homepage_url}
    if args.browser:
        browser_result = run_or_reuse("browser", lambda: run_browser(domain, homepage_url, timeout=config.get("browser_timeout", 30)))
        if isinstance(browser_result, dict) and browser_result.get("status") == "ok":
            dynamic = browser_result.get("dynamic_endpoints", {}) or {}
            merged = dict(jsapi.get("endpoints", {})) if isinstance(jsapi, dict) else {}
            for path, count in dynamic.items():
                merged[path] = merged.get(path, 0) + count
            if isinstance(jsapi, dict):
                jsapi["endpoints"] = merged
                jsapi["dynamic_endpoints"] = dynamic
                jsapi["network_calls"] = browser_result.get("network_calls", [])
                merged_params = dict(jsapi.get("params", {}))
                for key, count in (browser_result.get("params", {}) or {}).items():
                    merged_params[key] = merged_params.get(key, 0) + count
                jsapi["params"] = merged_params
            module_status["browser"] = _module_status(True, browser_result.get("note", "completed"))
            _print("[browser] %s" % browser_result.get("note", ""), "green", use_colour)
        else:
            module_status["browser"] = _module_status(False, browser_result.get("note", browser_result.get("error", "skipped")))
            _print("[browser] %s" % browser_result.get("note", "skipped"), "yellow", use_colour)
    urls = run_or_reuse("urls", lambda: run_urls(domain, homepage_text, homepage_url,
                                                 assets.get("sitemap_urls", []) if isinstance(assets, dict) else [],
                                                 assets.get("robots", "") if isinstance(assets, dict) else "",
                                                 timeout=timeout, limiter=limiter, depth=config["depth"],
                                                 max_pages=config["max_pages"], max_archive_urls=config["max_archive_urls"]))
    openapi_paths = []
    if isinstance(jsapi, dict):
        for doc in jsapi.get("openapi", []):
            openapi_paths.extend(doc.get("paths", []))
    business = run_or_reuse("business", lambda: run_business(
        jsapi.get("endpoints", {}) if isinstance(jsapi, dict) else {},
        homepage_text, openapi_paths))
    leads = run_ranking(
        jsapi.get("endpoints", {}) if isinstance(jsapi, dict) else {},
        jsapi.get("secret_hits", []) if isinstance(jsapi, dict) else [],
        business if isinstance(business, dict) else {},
        jsapi.get("openapi", []) if isinstance(jsapi, dict) else [],
        jsapi.get("graphql", []) if isinstance(jsapi, dict) else [])
    module_status["ranking"] = _module_status(True, "%d lead(s) ranked" % len(leads))
    duplicates = run_or_reuse("duplicates", lambda: run_duplicates(domain, leads, timeout=timeout, limiter=limiter))
    coverage = run_coverage(
        jsapi.get("endpoints", {}) if isinstance(jsapi, dict) else {},
        jsapi.get("params", {}) if isinstance(jsapi, dict) else {},
        assets if isinstance(assets, dict) else {},
        urls if isinstance(urls, dict) else {})
    module_status["coverage"] = _module_status(True, "overall coverage %s%%" % coverage.get("overall_coverage_percent", 0))
    ai_result = {"status": "skipped", "provider": str(config.get("ai_provider") or "openai"),
                 "model": str(config.get("ai_model") or "gpt-4o-mini"), "error": None,
                 "note": "AI not requested. Run with --ai and an AI key to enable it.",
                 "business_explanation": "", "owner_binding_explanation": "",
                 "lead_enrichment": [], "duplicate_notes": ""}
    if args.ai:
        ai_overrides = dict(config)
        if args.ai_provider:
            ai_overrides["ai_provider"] = args.ai_provider
        if args.ai_model:
            ai_overrides["ai_model"] = args.ai_model
        ai_result = run_ai(domain, leads, business if isinstance(business, dict) else {},
                           jsapi if isinstance(jsapi, dict) else {}, config=ai_overrides,
                           cli_key=args.ai_key, timeout=config.get("ai_timeout", 30))
        if ai_result.get("status") == "ok":
            leads = apply_ai_enrichment(leads, ai_result)
            module_status["ai"] = _module_status(True, ai_result.get("note", "completed"))
            _print("[ai] %s" % ai_result.get("note", ""), "green", use_colour)
            if ai_result.get("duplicate_notes") and isinstance(duplicates, dict):
                duplicates["ai_duplicate_notes"] = ai_result["duplicate_notes"]
        else:
            module_status["ai"] = _module_status(False, ai_result.get("note", ai_result.get("error", "skipped")))
            _print("[ai] %s" % ai_result.get("note", "skipped"), "yellow", use_colour)
    diff_result = None
    if args.diff_against:
        old_report, diff_error = load_report(args.diff_against)
        if diff_error:
            module_status["diff"] = _module_status(False, "diff failed: %s" % diff_error)
            _print("Warning: diff failed: %s" % diff_error, "yellow", use_colour)
            logger.warning("Diff failed: %s", diff_error)
        else:
            # Build a minimal new-report shape for comparison; full data is added below.
            new_shape = {"domain": domain, "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                         "jsapi": jsapi if isinstance(jsapi, dict) else {},
                         "assets": assets if isinstance(assets, dict) else {},
                         "leads": leads}
            diff_result = compare_reports(old_report, new_shape)
            module_status["diff"] = _module_status(True, "new endpoints %s, removed %s" % (
                diff_result["summary"]["new_endpoints"], diff_result["summary"]["removed_endpoints"]))
    # Checklist sections 2-14. Default run is passive only; active checks run
    # only when --active is passed. Each module records ok/partial/skipped/failed.
    def _checklist_ctx(extra=None):
        ctx = {"assets": assets if isinstance(assets, dict) else {},
               "jsapi": jsapi if isinstance(jsapi, dict) else {},
               "urls": urls if isinstance(urls, dict) else {},
               "business": business if isinstance(business, dict) else {},
               "homepage_text": homepage_text, "homepage_url": homepage_url,
               "config": config, "api_keys": api_keys, "leads": leads,
               "coverage": coverage, "module_status": module_status,
               "diff": diff_result, "output_folder": str(output_dir),
               "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}
        if extra:
            ctx.update(extra)
        return ctx
    active = bool(args.active)
    # Checklist sections 2-14, run in parallel: each module only reads
    # the shared context (assets/jsapi/urls/business/leads/coverage),
    # so they are independent of each other. Each gets a deep copy of
    # the context so no two threads share a mutable dict. Monitor runs
    # after livehosts, because it consumes livehosts' result.
    _ctx_snapshot = _checklist_ctx()
    _checklist = run_many([
        ("passive", lambda: run_passive(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("subdomains", lambda: run_subdomains(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("livehosts", lambda: run_livehosts(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("fingerprint", lambda: run_fingerprint(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("content", lambda: run_content(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("apidiscovery", lambda: run_apidiscovery(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("jsanalysis", lambda: run_jsanalysis(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("params", lambda: run_params(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("authmap", lambda: run_authmap(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("cloud", lambda: run_cloud(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("emaildns", lambda: run_emaildns(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
        ("expand", lambda: run_expand(domain, timeout=timeout, limiter=limiter, active=active, context=copy.deepcopy(_ctx_snapshot))),
    ])
    passive = _checklist["passive"]
    subdomains = _checklist["subdomains"]
    livehosts = _checklist["livehosts"]
    fingerprint = _checklist["fingerprint"]
    content = _checklist["content"]
    apidiscovery = _checklist["apidiscovery"]
    jsanalysis = _checklist["jsanalysis"]
    params = _checklist["params"]
    authmap = _checklist["authmap"]
    cloud = _checklist["cloud"]
    emaildns = _checklist["emaildns"]
    expand = _checklist["expand"]
    monitor = run_or_reuse("monitor", lambda: run_monitor(domain, timeout=timeout, limiter=limiter, active=active, context=_checklist_ctx({"livehosts": livehosts if isinstance(livehosts, dict) else {}})))
    # Merge subdomains observed in archive URLs (urlscan.io / OTX, already
    # collected by the passive module) into the subdomain lists. These
    # are hostnames actually observed in public archive data, not
    # invented names; the source is recorded on the assets entry. This
    # matters because the CT sources (crt.sh / CertSpotter / BufferOver)
    # are flaky behind some proxies and can all fail on a given run,
    # while the archive URLs are collected reliably.
    _archive_hosts = _archive_hosts_from_urls(
        [((passive.get("archive_urls") or []) if isinstance(passive, dict) else []),
         ((urls.get("archive_urls") or []) if isinstance(urls, dict) else [])], domain)
    if _archive_hosts and isinstance(assets, dict):
        _before = set(assets.get("subdomains", []))
        _new = _archive_hosts - _before
        assets["subdomains"] = sorted(_before | _archive_hosts)
        if _new:
            assets["subdomain_source"] = "%s; +%d observed in archive URLs (urlscan.io/OTX)" % (
                assets.get("subdomain_source", ""), len(_new))
            logger.info("Merged %d archive-observed subdomains", len(_new))
        if isinstance(subdomains, dict):
            subdomains["subdomains"] = sorted(set(subdomains.get("subdomains", [])) | _archive_hosts)
            subdomains["sources"]["archive_urls"] = len(_archive_hosts)
        _save_cache(output_dir, cache)
    data = {
        "tool": "ReconOne", "version": __version__, "domain": domain,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "config_source": config_source, "browser_flag": bool(args.browser),
        "ai_flag": bool(args.ai), "active_flag": bool(args.active), "browser": browser_result,
        "ai": ai_result, "diff": diff_result,
        "scope": scope if isinstance(scope, dict) else {},
        "tools": check_tools(),
        "parallel_workers": int(config.get("parallel_workers", 6)),
        "assets": assets if isinstance(assets, dict) else {},
        "jsapi": jsapi if isinstance(jsapi, dict) else {},
        "urls": urls if isinstance(urls, dict) else {},
        "business": business if isinstance(business, dict) else {},
        "leads": leads, "duplicates": duplicates if isinstance(duplicates, dict) else {},
        "coverage": coverage, "module_status": module_status,
        "passive": passive if isinstance(passive, dict) else {},
        "subdomains": subdomains if isinstance(subdomains, dict) else {},
        "livehosts": livehosts if isinstance(livehosts, dict) else {},
        "fingerprint": fingerprint if isinstance(fingerprint, dict) else {},
        "content": content if isinstance(content, dict) else {},
        "apidiscovery": apidiscovery if isinstance(apidiscovery, dict) else {},
        "jsanalysis": jsanalysis if isinstance(jsanalysis, dict) else {},
        "params": params if isinstance(params, dict) else {},
        "authmap": authmap if isinstance(authmap, dict) else {},
        "cloud": cloud if isinstance(cloud, dict) else {},
        "emaildns": emaildns if isinstance(emaildns, dict) else {},
        "expand": expand if isinstance(expand, dict) else {},
        "monitor": monitor if isinstance(monitor, dict) else {},
    }
    # Save the run-history entry (section 14) so every run is recorded.
    try:
        history_path = output_dir / "run-history.json"
        history = []
        if history_path.is_file():
            try:
                history = json.loads(history_path.read_text(encoding="utf-8"))
                if not isinstance(history, list):
                    history = []
            except Exception:
                history = []
        entry = (monitor.get("run_history") if isinstance(monitor, dict) else None) or {
            "domain": domain, "generated_utc": data["generated_utc"],
            "endpoints": len(jsapi.get("endpoints", {})) if isinstance(jsapi, dict) else 0,
            "subdomains": len(assets.get("subdomains", [])) if isinstance(assets, dict) else 0,
            "leads": len(leads), "coverage": coverage.get("overall_coverage_percent", 0)}
        history.append(entry)
        history_path.write_text(json.dumps(history, indent=2, default=str), encoding="utf-8")
        data["run_history"] = history
    except Exception as exc:
        logger.warning("Run-history writing failed: %s", exc)
    try:
        write_outputs(data, output_dir)
    except Exception as exc:
        logger.exception("Report writing failed")
        print("Error: report writing failed: %s" % exc, file=sys.stderr)
        return 1
    if diff_result:
        try:
            write_diff_outputs(diff_result, output_dir)
        except Exception as exc:
            logger.warning("Diff output writing failed: %s", exc)
    pdf_ok, pdf_path, pdf_error = build_pdf(data, output_dir)
    if pdf_ok:
        module_status["pdf"] = _module_status(True, "report.pdf written")
    else:
        module_status["pdf"] = _module_status(False, "PDF failed: %s (HTML, JSON and Markdown are still available)" % pdf_error)
        _print("Warning: PDF export failed: %s" % pdf_error, "yellow", use_colour)
        logger.warning("PDF failed: %s", pdf_error)
        # Rewrite JSON/HTML/MD so module_status includes the PDF note.
        try:
            write_outputs(data, output_dir)
        except Exception:
            pass
    elapsed = round(time.time() - started, 1)
    _print("Done in %ss." % elapsed, "green", use_colour)
    _print("Endpoints: %s | Subdomains: %s | Leads: %s | Coverage: %s%%" % (
        len(jsapi.get("endpoints", {})) if isinstance(jsapi, dict) else 0,
        len(assets.get("subdomains", [])) if isinstance(assets, dict) else 0,
        len(leads), coverage.get("overall_coverage_percent", 0)), None, use_colour)
    _print("Report: %s" % (output_dir / "report.html"), "cyan", use_colour)
    _print("Log: %s" % log_path, "grey", use_colour)
    logger.info("ReconOne finished for %s in %ss, leads=%d, coverage=%s%%", domain, elapsed, len(leads), coverage.get("overall_coverage_percent", 0))
    # Exit 0 when a report was produced, even if some sources failed. Failures are in the report.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
