"""Content and hidden page discovery (Section 6).

Passive GETs always run. Directory brute-force, backup-file checks and
recursive brute-force are active-only and capped to avoid DoS.
"""
import re
import shutil
import subprocess

from .utils import http_get, parallel_map

STANDARD_FILES = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
                  "/.well-known/", "/security.txt", "/crossdomain.xml", "/humans.txt"]
# Single-request-each passive sensitive-file checks, capped at 12.
SENSITIVE_FILES = ["/.git/HEAD", "/.env", "/.svn/entries", "/.DS_Store",
                   "/config.json", "/backup.sql", "/phpinfo.php", "/web.config",
                   "/.git/config", "/.htaccess", "/wp-config.php.bak", "/database.sql"]
DEBUG_ADMIN_PATHS = ["/admin", "/console", "/actuator", "/actuator/health",
                     "/debug", "/server-status", "/swagger", "/swagger-ui",
                     "/graphql", "/api/docs"]

WORDLIST = ["admin", "login", "backup", "config", "test", "api", "v1", "v2",
            "uploads", "images", "css", "js", "static", "assets", "private",
            "internal", "dev", "staging", "dashboard", "panel", "console",
            "portal", "user", "users", "account", "register", "signup",
            "forgot", "reset", "auth", "oauth", "token", "data", "files",
            "download", "media", "docs", "help", "support", "search",
            "wp-admin", "wp-content", "includes", "lib", "src", "tmp",
            "temp", "old", "new", "beta", "demo", "secure", "manage"]
EXTENSIONS = [".php", ".bak", ".old", ".zip", ".json", ".txt", ".swp"]
BACKUP_BASES = ["index.php", "index.html", "wp-config.php", "config.php",
                ".env", "database.sql"]
BACKUP_SUFFIXES = [".bak", ".old", "~", ".swp", ".zip", ".tar.gz", ".orig", ".save"]
MAX_BRUTEFORCE_REQUESTS = 120
MAX_RECURSIVE_REQUESTS = 40


def _get(domain, path, timeout, limiter, errors):
    url = "https://" + domain + path
    result = http_get(url, timeout=timeout, limiter=limiter)
    entry = {"path": path, "url": url, "status": result["status"],
             "content_length": len(result["content"] or b"") if result["ok"] else 0,
             "error": result["error"]}
    if result["error"]:
        errors.append("GET failed %s: %s" % (url, result["error"]))
    return entry


def _crawl_cli(domain, timeout, errors):
    """katana / hakrawler / gospider if installed (60s, depth limited)."""
    url = "https://" + domain + "/"
    if shutil.which("katana"):
        try:
            proc = subprocess.run(["katana", "-u", url, "-d", "2", "-silent"],
                                  capture_output=True, text=True, timeout=60)
            return [line.strip() for line in (proc.stdout or "").splitlines()
                    if line.strip().startswith("http")], "katana"
        except Exception as exc:
            errors.append("katana failed: %s" % exc)
    if shutil.which("hakrawler"):
        try:
            proc = subprocess.run(["hakrawler"], input=url, capture_output=True,
                                  text=True, timeout=60)
            return [line.strip() for line in (proc.stdout or "").splitlines()
                    if line.strip().startswith("http")], "hakrawler"
        except Exception as exc:
            errors.append("hakrawler failed: %s" % exc)
    if shutil.which("gospider"):
        try:
            proc = subprocess.run(["gospider", "-s", url, "-d", "2", "-q"],
                                  capture_output=True, text=True, timeout=60)
            found = re.findall(r"https?://[^\s\"'<>]+", proc.stdout or "")
            return sorted(set(found)), "gospider"
        except Exception as exc:
            errors.append("gospider failed: %s" % exc)
    return None, ""


def _historical_cli(domain, errors):
    """waybackurls / gau if installed; else None (recorded as skipped)."""
    if shutil.which("waybackurls"):
        try:
            proc = subprocess.run(["waybackurls", domain], capture_output=True,
                                  text=True, timeout=60)
            return [line.strip() for line in (proc.stdout or "").splitlines()
                    if line.strip().startswith("http")]
        except Exception as exc:
            errors.append("waybackurls failed: %s" % exc)
            return []
    if shutil.which("gau"):
        try:
            proc = subprocess.run(["gau", domain], capture_output=True,
                                  text=True, timeout=60)
            return [line.strip() for line in (proc.stdout or "").splitlines()
                    if line.strip().startswith("http")]
        except Exception as exc:
            errors.append("gau failed: %s" % exc)
            return []
    return None


def run_content(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context or {}
    errors = []
    result = {"standard_files": [], "crawled_urls": [], "historical_urls": [],
              "dir_bruteforce": {}, "sensitive_files": [], "debug_admin_paths": [],
              "backup_candidates": {}, "bypass_candidates": [], "recursive": {},
              "status": "ok", "note": "", "errors": errors}
    bypass = []

    def _record(entry):
        if entry.get("status") in (401, 403):
            bypass.append({"url": entry["url"], "status": entry["status"],
                           "note": "noted for later testing, no bypass attempted"})
        return entry

    # Standard files: passive GETs, probed in parallel (independent paths).
    std_entries = parallel_map(lambda p: _get(domain, p, timeout, limiter, errors),
                               STANDARD_FILES)
    result["standard_files"] = [_record(e) for e in std_entries if e is not None]

    # Crawling: CLI wrapper, else context crawled list.
    cli_urls, cli_tool = _crawl_cli(domain, timeout, errors)
    if cli_urls is not None:
        result["crawled_urls"] = sorted(set(cli_urls))[:500]
        crawl_note = "%s crawled %d URLs" % (cli_tool, len(result["crawled_urls"]))
    else:
        urls_ctx = ctx.get("urls") or {}
        crawled = urls_ctx.get("crawled") or ctx.get("crawled_urls") or []
        result["crawled_urls"] = sorted({u for u in crawled if isinstance(u, str)})[:500]
        crawl_note = "no katana/hakrawler/gospider installed; reused %d crawled URL(s) from context" % len(result["crawled_urls"])

    # Historical URLs: context archive URLs, plus CLI if installed.
    urls_ctx = ctx.get("urls") or {}
    historical = list(urls_ctx.get("archive_urls") or ctx.get("archive_urls") or [])
    cli_hist = _historical_cli(domain, errors)
    if cli_hist is not None:
        historical.extend(cli_hist)
        hist_note = "waybackurls/gau added %d URL(s)" % len(cli_hist)
    else:
        hist_note = "waybackurls/gau not installed; skipped"
    result["historical_urls"] = sorted({u for u in historical if isinstance(u, str)})[:500]

    # Sensitive files: passive GET only, single request each, max 12.
    sens_entries = parallel_map(lambda p: _get(domain, p, timeout, limiter, errors),
                                SENSITIVE_FILES[:12])
    for entry in sens_entries:
        if entry is None:
            continue
        entry = _record(entry)
        entry["exposed_candidate"] = entry.get("status") == 200
        result["sensitive_files"].append(entry)

    # Debug/admin paths: GET only, record status.
    dbg_entries = parallel_map(lambda p: _get(domain, p, timeout, limiter, errors),
                               DEBUG_ADMIN_PATHS)
    result["debug_admin_paths"] = [_record(e) for e in dbg_entries if e is not None]

    # Directory / file brute-force: active only, capped at 120 requests.
    found_dirs = []
    if not active:
        result["dir_bruteforce"] = {"status": "skipped", "found": [],
                                    "note": "Active only: run with --active"}
    else:
        candidates = ["/" + w for w in WORDLIST]
        for word in WORDLIST[:12]:
            for ext in EXTENSIONS:
                candidates.append("/" + word + ext)
        candidates = candidates[:MAX_BRUTEFORCE_REQUESTS]
        found = []
        for path in candidates:
            entry = _record(_get(domain, path, timeout, limiter, errors))
            if entry.get("status") is not None and entry["status"] != 404:
                found.append(entry)
                if entry["status"] == 200 and "." not in path.rsplit("/", 1)[-1]:
                    found_dirs.append(path)
        result["dir_bruteforce"] = {"status": "ok", "found": found,
                                    "note": "Checked %d candidate(s) (capped at %d); %d non-404"
                                            % (len(candidates), MAX_BRUTEFORCE_REQUESTS, len(found))}

    # Backup/temp files: candidates always listed; checked only if active.
    backup_candidates = []
    for base in BACKUP_BASES:
        for suffix in BACKUP_SUFFIXES:
            backup_candidates.append("/" + base + suffix)
    if not active:
        result["backup_candidates"] = {"status": "skipped",
                                       "candidates": backup_candidates,
                                       "checked": [],
                                       "note": "Active only: run with --active; candidate list only, not probed"}
    else:
        checked = []
        for path in backup_candidates[:24]:
            entry = _record(_get(domain, path, timeout, limiter, errors))
            if entry.get("status") is not None and entry["status"] != 404:
                checked.append(entry)
        result["backup_candidates"] = {"status": "ok",
                                       "candidates": backup_candidates,
                                       "checked": checked,
                                       "note": "Checked %d backup candidate(s); %d non-404"
                                               % (min(24, len(backup_candidates)), len(checked))}

    # 403/401 bypass candidates collected from this module's GETs.
    result["bypass_candidates"] = bypass

    # Recursive brute-force: active only, up to 3 interesting dirs, 1 level, max 40.
    if not active:
        result["recursive"] = {"status": "skipped", "found": [],
                               "note": "Active only: run with --active"}
    elif not found_dirs:
        result["recursive"] = {"status": "skipped", "found": [],
                               "note": "No interesting (status 200) directories found to recurse into"}
    else:
        found = []
        budget = MAX_RECURSIVE_REQUESTS
        for directory in found_dirs[:3]:
            for word in WORDLIST[:13]:
                if budget <= 0:
                    break
                budget -= 1
                entry = _record(_get(domain, directory.rstrip("/") + "/" + word,
                                     timeout, limiter, errors))
                if entry.get("status") is not None and entry["status"] != 404:
                    found.append(entry)
        result["recursive"] = {"status": "ok", "found": found,
                               "note": "Recursed one level into %d directorie(s); %d non-404"
                                       % (min(3, len(found_dirs)), len(found))}

    result["note"] = ("%s; %s; %d standard file(s), %d sensitive file(s), "
                      "%d debug path(s), %d bypass candidate(s)."
                      % (crawl_note, hist_note, len(result["standard_files"]),
                         len(result["sensitive_files"]), len(result["debug_admin_paths"]),
                         len(bypass)))
    if errors:
        result["status"] = "partial"
    return result
