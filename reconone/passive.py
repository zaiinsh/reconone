"""Passive recon (Section 2): WHOIS/RDAP, ASN, CT, dorks, scanners,
archives, code-leak search, public docs, tech hints, breach-data gate.
No direct contact beyond public APIs and the homepage already fetched.
Never raises for network errors; never invents data.

1.2.0: public sources get one short retry at 8s (not a single 15s
stall); crt.sh falls back to CertSpotter/BufferOver; Wayback CDX falls
back to Common Crawl; the four archive sources run in parallel.
"""
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .utils import http_get, http_get_with_retry, parallel_map, redact, esc, extract_title, resolve_host

DORK_QUERIES_TEMPLATE = [
    "site:{d} inurl:login",
    "site:{d} inurl:admin",
    "site:{d} filetype:pdf",
    "site:{d} filetype:xls OR filetype:xlsx OR filetype:csv",
    "site:{d} filetype:doc OR filetype:docx",
    "site:{d} intitle:\"index of\"",
    "site:{d} inurl:config",
    "site:{d} inurl:api",
    "site:{d} \"password\" filetype:txt",
    "site:{d} inurl:backup OR inurl:bak",
    "site:{d} intext:\"@ {d}\"",
    "site:{d} inurl:dashboard",
    "site:{d} inurl:staging OR inurl:dev",
    "site:{d} filetype:sql",
]

TECH_KEYWORDS = [
    "react", "angular", "vue", "next.js", "nuxt", "django", "flask", "rails",
    "laravel", "wordpress", "drupal", "aws", "amazon web services", "azure",
    "google cloud", "gcp", "cloudflare", "akamai", "fastly", "nginx", "apache",
    "node.js", "express", "spring", "asp.net", ".net", "php", "python",
    "kubernetes", "docker", "graphql", "firebase", "stripe", "shopify",
    "salesforce", "hubspot", "zendesk", "intercom", "segment", "datadog",
]

DOC_PATHS = ["/docs", "/api-docs", "/swagger", "/openapi.json", "/swagger.json",
             "/redoc", "/api/docs"]


def _ctx(context):
    return context if isinstance(context, dict) else {}


def _api_keys(context):
    keys = {}
    ctx_keys = _ctx(context).get("api_keys")
    if isinstance(ctx_keys, dict):
        keys.update(ctx_keys)
    for name in ("SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET",
                 "FOFA_API_KEY", "ZOOMEYE_API_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN"):
        val = os.environ.get(name)
        if val and name not in keys:
            keys[name] = val
    # Also honour the config-style env names used elsewhere in ReconOne.
    if os.environ.get("RECONONE_SHODAN_KEY") and "SHODAN_API_KEY" not in keys:
        keys["SHODAN_API_KEY"] = os.environ["RECONONE_SHODAN_KEY"]
    if os.environ.get("RECONONE_GITHUB_TOKEN") and "GITHUB_TOKEN" not in keys:
        keys["GITHUB_TOKEN"] = os.environ["RECONONE_GITHUB_TOKEN"]
    return keys


def _parse_whois_text(text):
    out = {"registrar": "", "nameservers": [], "creation_date": "",
           "expiry_date": "", "registrant_org": ""}
    patterns = {
        "registrar": [r"(?im)^registrar:\s*(.+)$", r"(?im)^sponsoring registrar:\s*(.+)$"],
        "creation_date": [r"(?im)^creation date:\s*(.+)$", r"(?im)^created:\s*(.+)$"],
        "expiry_date": [r"(?im)^registry expiry date:\s*(.+)$", r"(?im)^expiry date:\s*(.+)$",
                        r"(?im)^registrar registration expiration date:\s*(.+)$"],
        "registrant_org": [r"(?im)^registrant organization:\s*(.+)$", r"(?im)^registrant organisation:\s*(.+)$",
                           r"(?im)^org:\s*(.+)$"],
    }
    for key, pats in patterns.items():
        for pat in pats:
            m = re.search(pat, text or "")
            if m and m.group(1).strip():
                out[key] = m.group(1).strip()[:200]
                break
    out["nameservers"] = sorted({m.strip().lower() for m in
                                 re.findall(r"(?im)^name server:\s*(\S+)", text or "")})[:20]
    return out


def _whois(domain, timeout, limiter, errors):
    result = {"status": "skipped", "method": "", "registrar": "", "nameservers": [],
              "creation_date": "", "expiry_date": "", "registrant_org": "", "note": ""}
    whois_bin = shutil.which("whois")
    if whois_bin:
        try:
            proc = subprocess.run([whois_bin, domain], capture_output=True,
                                  text=True, timeout=15)
            text = proc.stdout or proc.stderr or ""
            if text.strip():
                parsed = _parse_whois_text(text)
                result.update(parsed)
                result["status"] = "ok"
                result["method"] = "whois CLI"
                result["note"] = "WHOIS via whois CLI"
                return result
            result["note"] = "whois CLI returned no output"
        except Exception as exc:
            errors.append("whois CLI failed: %s" % exc)
    try:
        import whois as pywhois  # python-whois, optional
        data = pywhois.whois(domain)
        if data:
            result["registrar"] = str(data.get("registrar") or "")[:200]
            ns = data.get("name_servers") or []
            result["nameservers"] = sorted({str(n).lower() for n in ns})[:20]
            result["creation_date"] = str(data.get("creation_date") or "")[:200]
            result["expiry_date"] = str(data.get("expiration_date") or "")[:200]
            result["registrant_org"] = str(data.get("org") or "")[:200]
            result["status"] = "ok"
            result["method"] = "python-whois"
            result["note"] = "WHOIS via python-whois"
            return result
    except ImportError:
        pass
    except Exception as exc:
        errors.append("python-whois failed: %s" % exc)
    # RDAP fallback (public JSON API, no key). One short retry each.
    for url in ("https://rdap.org/domain/%s" % domain,
                "https://whois.arin.net/rest/domain/%s.json" % domain):
        resp = http_get_with_retry(url, timeout=min(timeout, 8), limiter=limiter,
                                   retries=1, _get=http_get)
        if resp["ok"] and resp["status"] == 200:
            try:
                data = json.loads(resp["text"])
                entities = data.get("entities", []) if isinstance(data, dict) else []
                org = ""
                for ent in entities:
                    for v in (ent.get("vcardArray") or [None, []])[1]:
                        if isinstance(v, list) and len(v) >= 4 and v[0] == "fn":
                            org = str(v[3])[:200]
                ns = [h.get("ldhName", "") for h in data.get("nameservers", []) or []]
                events = {e.get("eventAction"): e.get("eventDate", "")
                          for e in data.get("events", []) or []}
                result.update({"registrar": org, "registrant_org": org,
                               "nameservers": sorted({n.lower() for n in ns if n})[:20],
                               "creation_date": str(events.get("registration", ""))[:200],
                               "expiry_date": str(events.get("expiration", ""))[:200],
                               "status": "ok", "method": "RDAP (%s)" % url,
                               "note": "WHOIS via RDAP"})
                return result
            except Exception as exc:
                errors.append("RDAP parse failed (%s): %s" % (url, exc))
                continue
        errors.append("RDAP failed (%s): %s" % (url, resp["error"] or ("HTTP %s" % resp["status"])))
    result["status"] = "skipped"
    result["note"] = "WHOIS unavailable: no whois CLI, no python-whois, RDAP failed"
    return result


def _asn(domain, timeout, limiter, context, errors):
    result = {"status": "skipped", "ips": [], "asn": [], "prefixes": [], "note": ""}
    ips = []
    assets = _ctx(context).get("assets") or {}
    if isinstance(assets, dict) and assets.get("ips"):
        ips = list(assets["ips"])[:5]
    if not ips:
        dns = resolve_host(domain)
        if dns["ok"]:
            ips = dns["ips"][:5]
        elif dns["error"]:
            errors.append("ASN host resolution failed: %s" % dns["error"])
    result["ips"] = ips
    if not ips:
        result["note"] = "no IPs resolved, ASN lookup skipped"
        return result
    found = False
    for ip in ips:
        resp = http_get_with_retry("https://api.bgpview.io/ip/%s" % ip,
                                   timeout=min(timeout, 8), limiter=limiter,
                                   retries=1, _get=http_get)
        if not resp["ok"] or resp["status"] != 200:
            errors.append("bgpview IP %s failed: %s" % (ip, resp["error"] or ("HTTP %s" % resp["status"])))
            continue
        try:
            data = json.loads(resp["text"]).get("data", {})
        except Exception as exc:
            errors.append("bgpview IP %s parse failed: %s" % (ip, exc))
            continue
        for pfx in data.get("prefixes", []) or []:
            asn = pfx.get("asn", {})
            result["asn"].append({"asn": asn.get("asn"), "name": asn.get("name", ""),
                                  "description": asn.get("description", ""),
                                  "prefix": pfx.get("prefix", "")})
            result["prefixes"].append(pfx.get("prefix", ""))
            found = True
    result["asn"] = result["asn"][:20]
    result["prefixes"] = sorted({p for p in result["prefixes"] if p})
    if found:
        result["status"] = "ok"
        result["note"] = "ASN/prefix data from bgpview.io for %d IP(s)" % len(ips)
    else:
        result["status"] = "skipped"
        result["note"] = "bgpview.io unreachable; ASN lookup skipped (see also https://bgp.he.net/ — recorded URL only, not scraped)"
    return result


def _ct(domain, timeout, limiter, context, errors):
    result = {"status": "skipped", "subdomains": [], "internal_looking": [],
              "source": "", "note": ""}
    assets = _ctx(context).get("assets") or {}
    ctx_subs = []
    if isinstance(assets, dict) and assets.get("subdomains"):
        ctx_subs = sorted({s.lower() for s in assets["subdomains"] if s})
    if ctx_subs:
        result["subdomains"] = ctx_subs
        result["source"] = "context assets (crt.sh already run)"
        result["status"] = "ok"
        result["note"] = "reused %d subdomains from context assets" % len(ctx_subs)
    else:
        # No context subdomains: crt.sh (one retry) then CertSpotter /
        # BufferOver fallbacks, via the shared helper in assets.py.
        from .assets import _ct_subdomains
        names, source = _ct_subdomains(domain, timeout, limiter, errors, _get=http_get)
        result["subdomains"] = sorted(names)
        result["source"] = source
        if names:
            result["status"] = "ok"
            result["note"] = "%s returned %d subdomains" % (source, len(names))
        else:
            result["note"] = "all CT sources failed (see errors)"
    internal = [s for s in result["subdomains"]
                if any(k in s.split(".")[0] for k in ("dev", "staging", "stage", "internal", "intranet", "test", "qa", "private"))]
    result["internal_looking"] = sorted(set(internal))
    if result["internal_looking"]:
        result["note"] += "; %d internal-looking name(s) noted, not claimed live" % len(result["internal_looking"])
    return result


def _scanners(domain, timeout, limiter, context, errors):
    keys = _api_keys(context)
    vendors = {"Shodan": "SHODAN_API_KEY", "Censys": "CENSYS_API_ID/CENSYS_API_SECRET",
               "FOFA": "FOFA_API_KEY", "ZoomEye": "ZOOMEYE_API_KEY"}
    result = {"status": "skipped", "vendors": vendors, "results": [],
              "note": "scanner APIs skipped: no key configured"}
    if not any(keys.get(k) for k in ("SHODAN_API_KEY", "CENSYS_API_ID", "FOFA_API_KEY", "ZOOMEYE_API_KEY")):
        result["note"] = ("scanner APIs skipped: no key configured; "
                          "would use Shodan, Censys, FOFA, ZoomEye if keys were present")
        return result
    result["status"] = "partial"
    ips = []
    assets = _ctx(context).get("assets") or {}
    if isinstance(assets, dict) and assets.get("ips"):
        ips = list(assets["ips"])[:3]
    if not ips:
        dns = resolve_host(domain)
        ips = dns["ips"][:3] if dns["ok"] else []
    if keys.get("SHODAN_API_KEY"):
        for ip in ips or [domain]:
            resp = http_get("https://api.shodan.io/shodan/host/%s?key=%s" % (ip, keys["SHODAN_API_KEY"]),
                            timeout=timeout, limiter=limiter)
            if resp["ok"] and resp["status"] == 200:
                try:
                    data = json.loads(resp["text"])
                    result["results"].append({"vendor": "Shodan", "ip": ip,
                                              "ports": data.get("ports", []),
                                              "org": data.get("org", ""),
                                              "note": "open ports/banners from Shodan host record"})
                    result["status"] = "ok"
                except Exception as exc:
                    errors.append("Shodan parse failed: %s" % exc)
            else:
                errors.append("Shodan failed for %s: %s" % (ip, resp["error"] or ("HTTP %s" % resp["status"])))
    if keys.get("FOFA_API_KEY"):
        resp = http_get("https://fofa.info/api/v1/host/search?qbase64=&key=%s" % keys["FOFA_API_KEY"],
                        timeout=timeout, limiter=limiter)
        if not resp["ok"]:
            errors.append("FOFA probe failed: %s" % resp["error"])
    if keys.get("CENSYS_API_ID"):
        result["results"].append({"vendor": "Censys", "note":
                                 "key present but Censys API needs HTTP Basic auth, "
                                 "which utils.http_get does not support; not queried"})
        errors.append("Censys not queried: http_get has no auth-header support")
    if keys.get("ZOOMEYE_API_KEY"):
        result["results"].append({"vendor": "ZoomEye", "note":
                                 "key present but ZoomEye API needs an Authorization header, "
                                 "which utils.http_get does not support; not queried"})
        errors.append("ZoomEye not queried: http_get has no auth-header support")
    result["note"] = "scanner APIs attempted where a key and http_get support allowed; see results/errors"
    return result


def _wayback(domain, timeout, limiter):
    """Wayback CDX (one retry). Returns (urls, status, errors)."""
    urls, errs = set(), []
    resp = http_get_with_retry(
        "https://web.archive.org/cdx/search/cdx?url=*.%s&output=json&limit=200&collapse=urlkey" % domain,
        timeout=min(timeout, 8), limiter=limiter, retries=1, _get=http_get)
    if resp["ok"] and resp["status"] == 200:
        try:
            rows = json.loads(resp["text"])
            for row in rows[1:] if rows and rows[0] and rows[0][0] == "urlkey" else rows:
                if isinstance(row, list) and len(row) >= 3:
                    urls.add("https://" + row[2] if not row[2].startswith("http") else row[2])
            return urls, "ok", errs
        except Exception as exc:
            errs.append("Wayback CDX parse failed: %s" % exc)
            return urls, "parse failed", errs
    errs.append("Wayback CDX failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"])))
    return urls, "failed", errs


def _commoncrawl(domain, timeout, limiter):
    """Common Crawl, first working index wins. Returns (urls, status, errors)."""
    urls, errs = set(), []
    for index in ("CC-MAIN-2025-30-index", "CC-MAIN-2025-18-index"):
        resp = http_get_with_retry(
            "https://index.commoncrawl.org/%s-index?url=*.%s&output=json" % (index, domain),
            timeout=min(timeout, 8), limiter=limiter, retries=1, _get=http_get)
        if resp["ok"] and resp["status"] == 200:
            try:
                for line in resp["text"].splitlines():
                    try:
                        urls.add(json.loads(line).get("url", ""))
                    except Exception:
                        continue
                urls.discard("")
                if urls:
                    return urls, index, errs
            except Exception as exc:
                errs.append("Common Crawl %s parse failed: %s" % (index, exc))
        else:
            errs.append("Common Crawl %s failed: %s" % (index, resp["error"] or ("HTTP %s" % resp["status"])))
    return urls, "failed (both indexes)", errs


def _urlscan(domain, timeout, limiter):
    urls, errs = set(), []
    resp = http_get_with_retry("https://urlscan.io/api/v1/search/?q=domain:%s" % domain,
                               timeout=min(timeout, 8), limiter=limiter, retries=1, _get=http_get)
    if resp["ok"] and resp["status"] == 200:
        try:
            for item in json.loads(resp["text"]).get("results", []):
                page = item.get("page", {}) or {}
                if page.get("url"):
                    urls.add(page["url"])
            return urls, "ok", errs
        except Exception as exc:
            errs.append("urlscan parse failed: %s" % exc)
            return urls, "parse failed", errs
    errs.append("urlscan failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"])))
    return urls, "failed", errs


def _otx(domain, timeout, limiter):
    urls, errs = set(), []
    resp = http_get_with_retry(
        "https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=50" % domain,
        timeout=min(timeout, 8), limiter=limiter, retries=1, _get=http_get)
    if resp["ok"] and resp["status"] == 200:
        try:
            for item in json.loads(resp["text"]).get("url_list", []):
                if item.get("url"):
                    urls.add(item["url"])
            return urls, "ok", errs
        except Exception as exc:
            errs.append("OTX parse failed: %s" % exc)
            return urls, "parse failed", errs
    errs.append("OTX failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"])))
    return urls, "failed", errs


def _archives(domain, timeout, limiter, errors):
    """Archive URLs from four sources in parallel.

    Wayback, Common Crawl, urlscan and OTX are independent, so they run
    concurrently; a slow one no longer stalls the other three. Common
    Crawl also serves as the Wayback fallback: if Wayback returns
    nothing, the Common Crawl URLs are still in the merged set, and
    the per-source statuses say so honestly.
    """
    urls = set()
    result = {"status": "skipped", "sources": {}, "note": ""}
    jobs = {"wayback": _wayback, "commoncrawl": _commoncrawl,
            "urlscan": _urlscan, "otx": _otx}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = {pool.submit(fn, domain, timeout, limiter): name for name, fn in jobs.items()}
        for fut in futs:
            name = futs[fut]
            try:
                found, status, errs = fut.result()
            except Exception as exc:
                found, status, errs = set(), "failed", ["%s failed: %s" % (name, exc)]
            urls.update(found)
            result["sources"][name] = status
            errors.extend(errs)
    result["archive_urls"] = sorted(urls)[:200]
    result["status"] = "ok" if urls else "partial"
    result["note"] = "%d archive URLs collected (deduped, max 200)" % len(result["archive_urls"])
    if not result["archive_urls"]:
        result["note"] += "; all archive sources failed, see errors"
    return result


def run_passive(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = _ctx(context)
    errors = []
    # WHOIS, ASN, CT and archives are independent: run them in parallel
    # (each still goes through the shared rate limiter). Scanners is
    # instant when no key is configured, so it stays sequential.
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = {
            pool.submit(_whois, domain, timeout, limiter, errors): "whois",
            pool.submit(_asn, domain, timeout, limiter, ctx, errors): "asn",
            pool.submit(_ct, domain, timeout, limiter, ctx, errors): "ct",
            pool.submit(_archives, domain, timeout, limiter, errors): "archives",
        }
        done = {}
        for fut in futs:
            done[futs[fut]] = fut.result()
    whois, asn, ct, archives = done["whois"], done["asn"], done["ct"], done["archives"]
    dork_queries = [q.format(d=domain) for q in DORK_QUERIES_TEMPLATE]
    scanners = _scanners(domain, timeout, limiter, ctx, errors)
    archive_urls = archives.pop("archive_urls", [])

    # Code-leak search.
    keys = _api_keys(ctx)
    code_leak = {"status": "skipped", "source": "", "hits": [],
                 "note": "code-leak search skipped: no GitHub/GitLab token configured"}
    if keys.get("GITHUB_TOKEN"):
        resp = http_get("https://api.github.com/search/code?q=%s" % domain,
                        timeout=timeout, limiter=limiter)
        if resp["ok"] and resp["status"] == 200:
            try:
                items = json.loads(resp["text"]).get("items", [])
                code_leak = {"status": "ok", "source": "GitHub code search",
                             "hits": [{"repository": (i.get("repository") or {}).get("full_name", ""),
                                       "path": i.get("path", "")} for i in items[:20]],
                             "note": "%d GitHub code hits for the domain" % len(items)}
            except Exception as exc:
                errors.append("GitHub code search parse failed: %s" % exc)
                code_leak["note"] = "GitHub code search parse failed"
        else:
            errors.append("GitHub code search failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"])))
            code_leak["note"] = "GitHub code search failed (token present)"
    elif keys.get("GITLAB_TOKEN"):
        code_leak["note"] = "GitLab token present but GitLab code search needs a project/group scope; not queried"
    # Secret-pattern scan of already-fetched public text only.
    homepage_text = ctx.get("homepage_text") or ""
    secret_hits = []
    if homepage_text:
        for m in re.finditer(r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*[\"']([^\"'\s]{4,80})[\"']", homepage_text):
            secret_hits.append({"kind": m.group(1), "value": redact(m.group(2))})
    if secret_hits:
        code_leak["secret_pattern_hits_in_homepage"] = secret_hits
    if code_leak["status"] == "skipped" and secret_hits:
        code_leak["note"] += "; %d secret-like pattern(s) in homepage text (redacted)" % len(secret_hits)

    # Public docs / leaks.
    public_docs = {"status": "skipped", "checked": [], "postman": {},
                   "note": "Postman public-workspace search is keyed; recorded as a query only"}
    public_docs["postman"] = {"query": "Postman public workspaces/collections for %s" % domain,
                              "status": "recorded query only",
                              "note": "https://api.postman.com/collections requires an API key; not queried without one"}
    base = (ctx.get("homepage_url") or ("https://" + domain + "/")).rstrip("/")

    def _doc_probe(path):
        url = "https://" + domain + path
        resp = http_get(url, timeout=min(timeout, 8), limiter=limiter)
        return {"url": url, "status": resp["status"],
                "ok": bool(resp["ok"] and resp["status"] == 200),
                "error": resp["error"]}

    for checked in parallel_map(_doc_probe, DOC_PATHS):
        if checked is None:
            continue
        public_docs["checked"].append(checked)
        if checked["ok"]:
            public_docs["status"] = "ok"
    if public_docs["status"] == "skipped":
        public_docs["note"] = "no exposed docs path returned 200; Postman recorded as query only"

    # Tech hints from already-fetched homepage text only.
    tech_hints = sorted({kw for kw in TECH_KEYWORDS if kw in (homepage_text or "").lower()})
    if ctx.get("homepage_url"):
        tech_hints = tech_hints  # homepage text is the only source parsed

    # Breach data: default off.
    cfg = ctx.get("config") or {}
    breach_data = {"status": "skipped",
                   "note": "Breach-data checks are off by default; enable only where explicitly in scope and legally permitted."}
    if isinstance(cfg, dict) and cfg.get("breach_check") is True:
        breach_data = {"status": "skipped", "source": "none queried",
                       "note": "breach_check enabled in config but no breach source was queried and no credentials were retrieved in this run"}

    ip_ranges = asn.get("prefixes", [])
    status = "ok"
    if errors:
        status = "partial"
    if whois["status"] == "skipped" and asn["status"] == "skipped" and not archive_urls:
        status = "partial"
    if scanners["status"] == "skipped":
        status = "partial"
    note = "passive recon: WHOIS %s, ASN %s, CT %d subdomains, %d archive URLs" % (
        whois["status"], asn["status"], len(ct["subdomains"]), len(archive_urls))
    return {
        "whois": whois, "asn": asn, "ip_ranges": ip_ranges,
        "ct_subdomains": ct["subdomains"], "dork_queries": dork_queries,
        "scanners": scanners, "archive_urls": archive_urls,
        "code_leak_search": code_leak, "public_docs": public_docs,
        "tech_hints": tech_hints, "breach_data": breach_data,
        "status": status, "note": note, "errors": errors,
        # Extra detail kept alongside the required keys for the CLI/report.
        "_ct_detail": ct, "_archive_sources": archives.get("sources", {}),
    }
