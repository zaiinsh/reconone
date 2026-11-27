"""JS and API extractor: endpoints, params, secret-like patterns, OpenAPI, GraphQL."""
import json
import re
from urllib.parse import urlparse, parse_qsl

from .utils import http_get, normalise_url, redact, same_host

ENDPOINT_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}]+(?:\?[A-Za-z0-9_\-=&%.]+)?)["'`]""")
FETCH_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|XMLHttpRequest|url\s*:\s*)[^)]{0,200}""", re.I)
SECRET_RE = re.compile(r"""(?i)(api[_-]?key|access[_-]?token|secret|password|passwd|aws[_-]?secret|private[_-]?key|client[_-]?secret)\s*[:=]\s*["']([^"'\s]{4,80})["']""")
OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api-docs", "/api/openapi.json",
                 "/v2/api-docs", "/v3/api-docs", "/.well-known/openapi.json", "/docs/openapi.json"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql"]


def extract_endpoints(text):
    found = {}
    for match in ENDPOINT_RE.finditer(text or ""):
        path = match.group(1)
        if len(path) < 2 or path.startswith("//"):
            continue
        if any(path.lower().endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico", ".map")):
            continue
        found[path] = found.get(path, 0) + 1
    return found


def extract_params(urls):
    params = {}
    for url in urls:
        try:
            for key, _value in parse_qsl(urlparse(url).query):
                params[key] = params.get(key, 0) + 1
        except Exception:
            continue
    return params


def extract_secrets(text, source):
    hits = []
    for match in SECRET_RE.finditer(text or ""):
        kind = match.group(1)
        value = match.group(2)
        # Skip obvious test values.
        if value.lower() in ("your-api-key", "xxx", "test", "example", "changeme"):
            continue
        hits.append({"kind": kind, "source": source, "value": redact(value),
                     "evidence": "pattern %s found in %s" % (kind, source)})
    return hits


def _probe_openapi(domain, timeout, limiter):
    docs = []
    for path in OPENAPI_PATHS:
        url = "https://" + domain + path
        result = http_get(url, timeout=timeout, limiter=limiter)
        if result["ok"] and result["status"] == 200:
            try:
                data = json.loads(result["text"])
                paths = data.get("paths", {}) if isinstance(data, dict) else {}
                docs.append({"url": url, "paths": sorted(paths.keys())[:200],
                             "path_count": len(paths), "status": 200})
            except Exception:
                docs.append({"url": url, "paths": [], "path_count": 0,
                             "status": 200, "note": "returned 200 but body was not JSON OpenAPI"})
    return docs


def _probe_graphql(domain, timeout, limiter):
    found = []
    for path in GRAPHQL_PATHS:
        url = "https://" + domain + path
        result = http_get(url, timeout=timeout, limiter=limiter)
        if result["ok"] and result["status"] in (200, 400, 405):
            found.append({"url": url, "status": result["status"],
                          "note": "GraphQL endpoint candidate, status %s on GET probe" % result["status"]})
    return found


def run_jsapi(domain, homepage_text, homepage_url, timeout=15, limiter=None, max_js_files=10, max_js_bytes=500000):
    result = {"endpoints": {}, "params": {}, "secret_hits": [], "js_files": [],
              "openapi": [], "graphql": [], "status": "ok", "errors": []}
    html = homepage_text or ""
    script_srcs = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, re.I)
    js_urls = []
    for src in script_srcs:
        full = normalise_url(homepage_url or ("https://" + domain + "/"), src)
        if full and same_host(full, domain):
            js_urls.append(full)
    result["js_files"] = js_urls[:max_js_files]
    all_text = html
    for js_url in result["js_files"]:
        fetched = http_get(js_url, timeout=timeout, limiter=limiter)
        if not fetched["ok"]:
            result["errors"].append("JS fetch failed %s: %s" % (js_url, fetched["error"]))
            continue
        body = fetched["text"]
        if len(body) > max_js_bytes:
            body = body[:max_js_bytes]
            result["errors"].append("JS file truncated at size cap: %s" % js_url)
        all_text += "\n" + body
        result["secret_hits"].extend(extract_secrets(body, js_url))
    result["secret_hits"].extend(extract_secrets(html, homepage_url or ("https://" + domain + "/")))
    endpoints = extract_endpoints(all_text)
    # Also count fetch-style calls that may use relative paths without quotes.
    for match in FETCH_RE.finditer(all_text):
        snippet = match.group(0)
        for path in extract_endpoints(snippet):
            endpoints[path] = endpoints.get(path, 0) + 1
    result["endpoints"] = endpoints
    all_urls = list(endpoints.keys())
    result["params"] = extract_params(all_urls)
    result["openapi"] = _probe_openapi(domain, timeout, limiter)
    for doc in result["openapi"]:
        for path in doc["paths"]:
            endpoints[path] = endpoints.get(path, 0) + 1
    result["endpoints"] = endpoints
    result["graphql"] = _probe_graphql(domain, timeout, limiter)
    if result["errors"]:
        result["status"] = "partial"
    return result
