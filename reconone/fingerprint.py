"""Technology fingerprinting (Section 5).

Local pattern table first; WhatWeb / Wappalyzer / httpx -tech-detect and
wafw00f are merged only when installed. Nothing is claimed without evidence.
"""
import hashlib
import json
import re
import shutil
import subprocess

from .utils import http_get, parallel_map, same_host, normalise_url

SECURITY_HEADERS = ["Strict-Transport-Security", "Content-Security-Policy",
                    "X-Frame-Options", "X-Content-Type-Options",
                    "Referrer-Policy", "Permissions-Policy"]

# (technology name, where to look, pattern, evidence template)
BODY_PATTERNS = [
    ("WordPress", "body", r"wp-includes/|wp-content/|wp-json/", "path %s in body"),
    ("Next.js", "body", r"/_next/|__NEXT_DATA__", "pattern %s in body"),
    ("React", "body", r"react-dom|_reactRoot|data-reactroot", "pattern %s in body"),
    ("Vue.js", "body", r"vue\.js|__VUE__|data-v-[0-9a-f]+", "pattern %s in body"),
    ("Angular", "body", r"ng-app|angular\.js|_ngcontent", "pattern %s in body"),
    ("Django", "body", r"csrfmiddlewaretoken|__django", "pattern %s in body"),
    ("Laravel", "body", r"laravel_session|_token.*laravel", "pattern %s in body"),
    ("Shopify", "body", r"cdn\.shopify\.com|Shopify\.theme", "pattern %s in body"),
    ("Drupal", "body", r"Drupal\.settings|sites/default/files", "pattern %s in body"),
    ("Joomla", "body", r"/media/jui/|joomla", "pattern %s in body"),
]
HEADER_TECHS = [
    ("Server", "server"), ("X-Powered-By", "x-powered-by"),
    ("X-AspNet-Version", "x-aspnet-version"), ("X-Generator", "x-generator"),
]
COOKIE_TECHS = [("WordPress", r"wordpress_|wp-settings"), ("PHPSESSID", r"PHPSESSID"),
                ("Django", r"sessionid|csrftoken"), ("Laravel", r"laravel_session"),
                ("ASP.NET", r"ASP.NET_SessionId"), ("Cloudflare", r"__cf_bm|cf_clearance")]

WAF_CDN_HEURISTICS = [
    ("Cloudflare", "header", r"cf-ray|cf-cache-status|__cf_bm"),
    ("Cloudflare", "cookie", r"__cf_bm|cf_clearance"),
    ("Akamai", "header", r"akamai|akamaized"),
    ("CloudFront", "header", r"cloudfront|x-amz-cf"),
    ("Fastly", "header", r"fastly|x-served-by.*cache"),
    ("Sucuri", "header", r"sucuri|x-sucuri"),
    ("Incapsula / Imperva", "header", r"incap_ses|visid_incap|incapsula"),
    ("AWS WAF / CloudFront", "header", r"x-amzn-requestid|awselb"),
]

LOGIN_PATHS = ["/login", "/admin", "/wp-admin", "/console", "/jira",
               "/gitlab", "/grafana", "/dashboard"]

JS_LIB_PATTERNS = [
    ("jQuery", re.compile(r"jquery[-/](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jQuery", re.compile(r"jQuery JavaScript Library v(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("React", re.compile(r"react(?:\.production|\.development)?[-/](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Vue.js", re.compile(r"vue(?:\.runtime)?[-/](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("AngularJS", re.compile(r"angular(?:\.min)?[-/](1\.\d+(?:\.\d+)?)", re.I)),
    ("Angular", re.compile(r"@angular/core[^0-9]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Lodash", re.compile(r"lodash(?:\.min)?[-/](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Lodash", re.compile(r"lodash v?(\d+\.\d+(?:\.\d+)?)", re.I)),
]


def _version_tuple(version):
    try:
        return tuple(int(p) for p in str(version).split("."))
    except Exception:
        return ()


def _check_js_cves(name, version):
    """Small local known-CVE pattern list; only fires on a matched version."""
    notes = []
    ver = _version_tuple(version)
    if name == "jQuery" and ver and ver < (3, 5, 0):
        notes.append("jQuery %s < 3.5.0: CVE-2020-11022 / CVE-2020-11023 (XSS via htmlPrefilter)" % version)
    if name == "Lodash" and ver and ver < (4, 17, 21):
        notes.append("Lodash %s < 4.17.21: CVE-2020-8203 / CVE-2021-23337 (prototype pollution)" % version)
    if name == "AngularJS" and version.startswith("1."):
        notes.append("AngularJS 1.x %s: end-of-life, CVE-2024-21490 / CVE-2023-26116 class (XSS / sandbox escape)" % version)
    return notes


def _tech_from_homepage(headers, body, errors):
    techs = []
    low_headers = {k.lower(): v for k, v in (headers or {}).items()}
    for label, key in HEADER_TECHS:
        value = low_headers.get(key, "")
        if value:
            techs.append({"name": label, "version": value,
                          "evidence": "%s: %s" % (label, value)})
    set_cookie = low_headers.get("set-cookie", "")
    for name, pattern in COOKIE_TECHS:
        if re.search(pattern, set_cookie, re.I):
            techs.append({"name": name, "version": "",
                          "evidence": "Set-Cookie matches %s" % pattern})
    body_text = body or ""
    for name, _where, pattern, template in BODY_PATTERNS:
        match = re.search(pattern, body_text, re.I)
        if match:
            techs.append({"name": name, "version": "",
                          "evidence": template % match.group(0)[:80]})
    gen = re.search(r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']""",
                    body_text, re.I)
    if gen:
        techs.append({"name": "Generator meta", "version": gen.group(1),
                      "evidence": "meta generator: %s" % gen.group(1)})
    seen, out = set(), []
    for tech in techs:
        key = (tech["name"], tech["version"])
        if key not in seen:
            seen.add(key)
            out.append(tech)
    return out


def _cli_tech_detect(domain, timeout, errors):
    """WhatWeb / Wappalyzer / httpx -tech-detect if installed; else []."""
    url = "https://" + domain + "/"
    if shutil.which("httpx"):
        try:
            proc = subprocess.run(["httpx", "-u", url, "-tech-detect", "-json", "-silent"],
                                  capture_output=True, text=True, timeout=60)
            for line in (proc.stdout or "").splitlines():
                try:
                    item = json.loads(line)
                except Exception:
                    continue
                return [{"name": t, "version": "", "evidence": "httpx -tech-detect"}
                        for t in (item.get("tech") or [])]
        except Exception as exc:
            errors.append("httpx -tech-detect failed: %s" % exc)
    if shutil.which("whatweb"):
        try:
            proc = subprocess.run(["whatweb", "--log-json=-", url],
                                  capture_output=True, text=True, timeout=60)
            data = json.loads(proc.stdout or "[]")
            names = []
            if isinstance(data, list) and data:
                plugins = (data[0] or {}).get("plugins", {})
                names = sorted(plugins.keys())
            return [{"name": n, "version": "", "evidence": "whatweb"} for n in names]
        except Exception as exc:
            errors.append("whatweb failed: %s" % exc)
    if shutil.which("wappalyzer"):
        try:
            proc = subprocess.run(["wappalyzer", url], capture_output=True,
                                  text=True, timeout=60)
            data = json.loads(proc.stdout or "{}")
            techs = data.get("technologies") or data.get("urls", {}).get(url, [])
            return [{"name": t.get("name", t) if isinstance(t, dict) else str(t),
                     "version": t.get("version", "") if isinstance(t, dict) else "",
                     "evidence": "wappalyzer"} for t in techs]
        except Exception as exc:
            errors.append("wappalyzer failed: %s" % exc)
    return []


def _security_headers(headers):
    low = {k.lower(): v for k, v in (headers or {}).items()}
    out = {}
    for header in SECURITY_HEADERS:
        value = low.get(header.lower(), "")
        out[header] = {"present": bool(value), "value": value[:200] if value else ""}
    missing = [h for h, v in out.items() if not v["present"]]
    return out, missing


def _cookie_flags(headers):
    raw = (headers or {}).get("Set-Cookie", "") or ""
    # requests collapses duplicate Set-Cookie headers; record what we have.
    cookies = []
    for part in re.split(r", (?=[^;]+=)", raw) if raw else []:
        name = part.split(";", 1)[0].split("=")[0].strip()
        low = part.lower()
        cookies.append({"name": name, "secure": "secure" in low,
                        "httponly": "httponly" in low,
                        "samesite": ("samesite=lax" in low and "Lax") or
                                    ("samesite=strict" in low and "Strict") or
                                    ("samesite=none" in low and "None") or ""})
    return cookies


def _waf_cdn(headers, body, errors):
    low_headers = {k.lower(): str(v) for k, v in (headers or {}).items()}
    header_blob = " ".join("%s: %s" % (k, v) for k, v in low_headers.items())
    cookie_blob = low_headers.get("set-cookie", "")
    found = []
    for name, kind, pattern in WAF_CDN_HEURISTICS:
        blob = header_blob if kind == "header" else cookie_blob
        match = re.search(pattern, blob, re.I)
        if match:
            found.append({"name": name, "evidence": "%s matches %s" % (kind, match.group(0)[:80])})
    seen, out = set(), []
    for item in found:
        if item["name"] not in seen:
            seen.add(item["name"])
            out.append(item)
    return out


def _wafw00f(domain, errors):
    if not shutil.which("wafw00f"):
        return []
    try:
        proc = subprocess.run(["wafw00f", "https://" + domain],
                              capture_output=True, text=True, timeout=60)
        out = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"is behind (?:a )?([A-Za-z0-9 .\-/]+?)(?: WAF)?\s*$", out, re.M | re.I)
        if match and "no waf" not in out.lower():
            return [{"name": match.group(1).strip(), "evidence": "wafw00f: %s" % match.group(0).strip()[:120]}]
    except Exception as exc:
        errors.append("wafw00f failed: %s" % exc)
    return []


def _js_library_versions(domain, homepage_text, homepage_url, context, timeout, limiter, errors):
    """Fetch up to 5 JS files from homepage_text; match version patterns only."""
    ctx = context or {}
    js_urls = []
    html = homepage_text or ""
    for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, re.I):
        full = normalise_url(homepage_url or ("https://" + domain + "/"), src)
        if full and same_host(full, domain):
            js_urls.append(full)
    jsapi = ctx.get("jsapi") or {}
    for url in jsapi.get("js_files") or []:
        if isinstance(url, str) and url not in js_urls:
            js_urls.append(url)
    libraries, cves = [], []
    for js_url in js_urls[:5]:
        fetched = http_get(js_url, timeout=timeout, limiter=limiter)
        if not fetched["ok"]:
            errors.append("JS fetch failed %s: %s" % (js_url, fetched["error"]))
            continue
        text = fetched["text"] or ""
        # Also match the file name itself (e.g. jquery-3.4.1.min.js).
        haystacks = [js_url, text[:200000]]
        for name, pattern in JS_LIB_PATTERNS:
            for hay in haystacks:
                match = pattern.search(hay)
                if match:
                    version = match.group(1)
                    libraries.append({"name": name, "version": version, "source": js_url})
                    for note in _check_js_cves(name, version):
                        cves.append({"library": name, "version": version,
                                     "source": js_url, "note": note})
                    break
    seen, uniq_libs = set(), []
    for lib in libraries:
        key = (lib["name"], lib["version"])
        if key not in seen:
            seen.add(key)
            uniq_libs.append(lib)
    seen, uniq_cves = set(), []
    for cve in cves:
        key = (cve["library"], cve["version"], cve["note"])
        if key not in seen:
            seen.add(key)
            uniq_cves.append(cve)
    return uniq_libs, uniq_cves


def run_fingerprint(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context or {}
    errors = []
    result = {"technologies": [], "security_headers": {}, "cookies": [],
              "waf_cdn": [], "origin_ip_hints": [], "js_library_cves": [],
              "login_panels": [], "status": "ok", "note": "", "errors": errors}
    homepage_url = ctx.get("homepage_url") or ("https://" + domain + "/")
    homepage_text = ctx.get("homepage_text") or ""
    home = http_get(homepage_url, timeout=timeout, limiter=limiter)
    if not home["ok"]:
        home = http_get("http://" + domain + "/", timeout=timeout, limiter=limiter)
    headers, body = {}, ""
    if home["ok"]:
        headers, body = home["headers"] or {}, home["text"] or ""
        homepage_text = homepage_text or body
        homepage_url = home["url"]
    else:
        errors.append("homepage fetch failed: %s" % home["error"])

    result["technologies"] = _tech_from_homepage(headers, body, errors)
    cli_techs = _cli_tech_detect(domain, timeout, errors)
    known = {(t["name"], t["version"]) for t in result["technologies"]}
    for tech in cli_techs:
        if (tech["name"], tech["version"]) not in known:
            result["technologies"].append(tech)
    if not result["technologies"]:
        result["technologies"] = [{"name": "unknown", "version": "",
                                   "evidence": "No identifying header or body pattern found"}]

    sec_headers, missing = _security_headers(headers)
    result["security_headers"] = {"headers": sec_headers, "missing": missing}
    result["cookies"] = _cookie_flags(headers)

    waf = _waf_cdn(headers, body, errors)
    waf.extend(_wafw00f(domain, errors))
    seen, uniq_waf = set(), []
    for item in waf:
        if item["name"] not in seen:
            seen.add(item["name"])
            uniq_waf.append(item)
    result["waf_cdn"] = uniq_waf  # empty = no evidence, never a claimed WAF

    # Origin-IP hints: evidence strings only, never a claimed origin IP.
    hints = ["Historical DNS is a manual check: SecurityTrails, ViewDNS.info, "
             "DNS History / dnsdumpster for %s (recorded query only, not run here)" % domain]
    assets = ctx.get("assets") or {}
    tls = assets.get("tls") or {}
    sans = tls.get("sans") or []
    if sans:
        hints.append("Certificate SANs from context: %s" % ", ".join(sans[:20]))
    favicon = http_get("https://" + domain + "/favicon.ico", timeout=timeout, limiter=limiter)
    if favicon["ok"] and favicon["content"]:
        digest = hashlib.md5(favicon["content"]).hexdigest()
        hints.append("favicon.ico md5 %s (hash only; not queried against any hash service)" % digest)
    elif favicon["error"]:
        errors.append("favicon fetch failed: %s" % favicon["error"])
    result["origin_ip_hints"] = hints

    _libs, cves = _js_library_versions(domain, homepage_text, homepage_url,
                                       ctx, timeout, limiter, errors)
    result["js_library_cves"] = cves
    result["js_libraries"] = _libs

    def _login_probe(path):
        url = "https://" + domain + path
        probe = http_get(url, timeout=timeout, limiter=limiter)
        entry = {"url": url, "status": probe["status"], "error": probe["error"]}
        if probe["error"]:
            errors.append("login panel probe failed %s: %s" % (url, probe["error"]))
        return entry

    result["login_panels"] = [e for e in parallel_map(_login_probe, LOGIN_PATHS) if e is not None]

    result["note"] = ("Found %d technologie(s), %d security header(s) missing, "
                      "%d WAF/CDN signal(s), %d JS library CVE(s), %d login panel(s) probed."
                      % (len(result["technologies"]), len(missing),
                         len(result["waf_cdn"]), len(cves), len(result["login_panels"])))
    if errors:
        result["status"] = "partial"
    return result
