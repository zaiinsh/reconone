"""API discovery (Section 7).

Swagger/OpenAPI, GraphQL, API versions, Postman collections, mobile-app
note and WebSocket extraction. GraphQL introspection POST is active-only:
a GET probe runs passively, the introspection query does not.
"""
import json
import re
import urllib.request
import urllib.error

from .utils import http_get, parallel_map

OPENAPI_PATHS = ["/swagger.json", "/api-docs", "/openapi.json",
                 "/swagger/v1/swagger.json", "/v3/api-docs", "/docs/openapi.json"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/graphiql"]
API_VERSION_PATHS = ["/v1/", "/v2/", "/v3/", "/internal/", "/api/v1/", "/api/v2/"]
WS_RE = re.compile(r"""wss?://[A-Za-z0-9.\-_:/?#=&%~+]+""")
INTROSPECTION_QUERY = {"query": "{ __schema { types { name } } }"}


def _probe_openapi(domain, timeout, limiter, errors, context):
    docs, seen = [], set()
    jsapi = (context or {}).get("jsapi") or {}
    for entry in jsapi.get("openapi") or []:
        url = entry.get("url") if isinstance(entry, dict) else None
        if url and url not in seen:
            seen.add(url)
            docs.append({"url": url, "paths": entry.get("paths") or [],
                         "path_count": entry.get("path_count", len(entry.get("paths") or [])),
                         "status": entry.get("status", 200), "source": "context jsapi"})
    todo = []
    for path in OPENAPI_PATHS:
        url = "https://" + domain + path
        if url in seen:
            continue
        seen.add(url)
        todo.append(url)

    def _probe(url):
        result = http_get(url, timeout=timeout, limiter=limiter)
        if result["error"]:
            errors.append("OpenAPI probe failed %s: %s" % (url, result["error"]))
            return None
        if result["ok"] and result["status"] == 200:
            try:
                data = json.loads(result["text"])
                paths = data.get("paths", {}) if isinstance(data, dict) else {}
                return {"url": url, "paths": sorted(paths.keys())[:200],
                        "path_count": len(paths), "status": 200,
                        "source": "live probe"}
            except Exception:
                return {"url": url, "paths": [], "path_count": 0, "status": 200,
                        "source": "live probe",
                        "note": "returned 200 but body was not JSON OpenAPI"}
        return None

    # Independent paths: probe in parallel, keep input order.
    for doc in parallel_map(_probe, todo):
        if doc:
            docs.append(doc)
    return docs


def _post_introspection(url, timeout, limiter, errors):
    """POST the GraphQL introspection query (active only). Stdlib urllib."""
    if limiter:
        limiter.wait()
    payload = json.dumps(INTROSPECTION_QUERY).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "ReconOne/1.0 (passive recon; read-only)",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            try:
                data = json.loads(body)
                types = (data.get("data") or {}).get("__schema", {}).get("types") or []
                return {"url": url, "status": resp.status, "introspection_enabled": bool(types),
                        "type_count": len(types),
                        "note": "Introspection returned %d type(s)" % len(types) if types
                                else "Introspection query returned no schema types"}
            except Exception:
                return {"url": url, "status": resp.status, "introspection_enabled": False,
                        "type_count": 0, "note": "Response was not JSON GraphQL"}
    except urllib.error.HTTPError as exc:
        return {"url": url, "status": exc.code, "introspection_enabled": False,
                "type_count": 0, "note": "HTTP %s on introspection POST" % exc.code}
    except Exception as exc:
        errors.append("GraphQL introspection POST failed %s: %s" % (url, exc))
        return {"url": url, "status": None, "introspection_enabled": False,
                "type_count": 0, "note": "Introspection POST failed: %s" % str(exc)[:120]}


def _find_postman_url(context):
    ctx = context or {}
    for key in ("postman_url", "postman_collection_url"):
        if ctx.get(key):
            return ctx[key]
    homepage_text = ctx.get("homepage_text") or ""
    match = re.search(r"https?://[^\s\"'<>]*postman[^\s\"'<>]*", homepage_text, re.I)
    if match:
        return match.group(0)
    jsapi = ctx.get("jsapi") or {}
    for endpoint in (jsapi.get("endpoints") or {}):
        if isinstance(endpoint, str) and "postman" in endpoint.lower():
            return endpoint
    for url in (ctx.get("urls") or {}).get("crawled") or []:
        if isinstance(url, str) and "postman" in url.lower():
            return url
    return None


def _websocket_endpoints(context):
    ctx = context or {}
    texts = []
    if ctx.get("homepage_text"):
        texts.append(("homepage_text", ctx["homepage_text"]))
    jsapi = ctx.get("jsapi") or {}
    for key, value in jsapi.items():
        if isinstance(value, str):
            texts.append(("jsapi.%s" % key, value))
        elif isinstance(value, dict):
            for sub, subval in value.items():
                if isinstance(subval, str):
                    texts.append(("jsapi.%s.%s" % (key, sub), subval))
    found, seen = [], set()
    for source, text in texts:
        for match in WS_RE.finditer(text or ""):
            url = match.group(0).rstrip(".,;")
            if url not in seen:
                seen.add(url)
                found.append({"url": url, "source": source})
    return found


def run_apidiscovery(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context or {}
    errors = []
    result = {"openapi_docs": [], "graphql": {}, "api_versions": [],
              "postman": {}, "mobile_endpoints": {}, "websocket_endpoints": [],
              "status": "ok", "note": "", "errors": errors}

    result["openapi_docs"] = _probe_openapi(domain, timeout, limiter, errors, ctx)

    # GraphQL: GET probes always; introspection POST active only.
    def _graphql_probe(path):
        url = "https://" + domain + path
        probe = http_get(url, timeout=timeout, limiter=limiter)
        entry = {"url": url, "status": probe["status"],
                 "error": probe["error"],
                 "note": "GraphQL endpoint candidate, status %s on GET probe" % probe["status"]}
        if probe["error"]:
            errors.append("GraphQL GET probe failed %s: %s" % (url, probe["error"]))
        return entry

    endpoints = [e for e in parallel_map(_graphql_probe, GRAPHQL_PATHS) if e is not None]
    if not active:
        introspection = {"status": "skipped",
                         "note": "Active only: run with --active"}
    else:
        introspection = {"status": "ok", "results": []}
        for entry in endpoints:
            if entry["status"] in (200, 400, 405):
                introspection["results"].append(
                    _post_introspection(entry["url"], timeout, limiter, errors))
        if not introspection["results"]:
            introspection["status"] = "skipped"
            introspection["note"] = "No GraphQL endpoint responded to the GET probe; nothing to introspect"
    result["graphql"] = {"endpoints": endpoints, "introspection": introspection}

    # API versions: GET probe, record status; older versions are candidates.
    def _version_probe(path):
        url = "https://" + domain + path
        probe = http_get(url, timeout=timeout, limiter=limiter)
        entry = {"path": path, "url": url, "status": probe["status"],
                 "error": probe["error"],
                 "note": "older version candidate" if path in ("/v1/", "/api/v1/") and probe["status"] == 200 else ""}
        if probe["error"]:
            errors.append("API version probe failed %s: %s" % (url, probe["error"]))
        return entry

    result["api_versions"] = [e for e in parallel_map(_version_probe, API_VERSION_PATHS) if e is not None]

    # Postman collections: only if a public URL is in context / homepage.
    postman_url = _find_postman_url(ctx)
    if not postman_url:
        result["postman"] = {"status": "skipped",
                             "note": "No public Postman collection URL found"}
    else:
        fetched = http_get(postman_url, timeout=timeout, limiter=limiter)
        if fetched["ok"] and fetched["status"] == 200:
            try:
                data = json.loads(fetched["text"])
                items = data.get("item", []) if isinstance(data, dict) else []
                result["postman"] = {"status": "ok", "url": postman_url,
                                     "item_count": len(items),
                                     "note": "Fetched public Postman collection"}
            except Exception:
                result["postman"] = {"status": "partial", "url": postman_url,
                                     "item_count": 0,
                                     "note": "Collection fetched but body was not JSON"}
        else:
            errors.append("Postman fetch failed %s: %s" % (postman_url, fetched["error"]))
            result["postman"] = {"status": "failed", "url": postman_url,
                                 "note": "Postman collection fetch failed"}

    # Mobile app endpoints: manual note, no binary available to this tool.
    result["mobile_endpoints"] = {
        "status": "manual",
        "note": "Decompile the APK/IPA and capture traffic manually; no mobile binary was available to this tool."}

    result["websocket_endpoints"] = _websocket_endpoints(ctx)

    result["note"] = ("Found %d OpenAPI doc(s), %d GraphQL endpoint candidate(s), "
                      "%d API version probe(s), %d WebSocket endpoint(s)."
                      % (len(result["openapi_docs"]), len(endpoints),
                         len(result["api_versions"]), len(result["websocket_endpoints"])))
    if errors:
        result["status"] = "partial"
    return result
