"""JavaScript analysis: JS files, source maps, hidden endpoints, secrets, client logic.

Read-only: fetches JS files and their source maps with GET. Never sends
payloads, never logs in, never executes the JavaScript.
"""
import json
import re
from urllib.parse import urlparse, parse_qsl

from .jsapi import extract_endpoints, extract_secrets
from .utils import http_get, redact, esc, extract_title, resolve_host, same_host, normalise_url

CHUNK_RE = re.compile(r"""["'`]([^"'`\s]*?(?:chunk|bundle|main\.|vendor\.)[^"'`\s]*?\.js[^"'`\s]*)["'`]""", re.I)
ROUTE_RE = re.compile(r"""(?:app|router)\.(?:get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]|path\s*:\s*["'`]([^"'`]+)["'`]|route\s*\(\s*["'`]([^"'`]+)["'`]""", re.I)
ROLE_RE = re.compile(r"""(isAdmin|is_admin|role\s*===?\s*["'][^"'`]+["']|role\s*!==?\s*["'][^"'`]+["']|user\.role|currentUser\.role|isSuperuser|is_superuser)""", re.I)
FLAG_RE = re.compile(r"""(featureFlag|feature_flag|enable[A-Z][A-Za-z0-9]*|beta[A-Z][A-Za-z0-9]*|isBeta|flags\.[A-Za-z0-9_]+)""")
ADMIN_FN_RE = re.compile(r"""(adminPanel|admin_panel|debugMode|debug_mode|showAdmin|enableAdmin|godMode|backdoor)""", re.I)
AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
INTERNAL_URL_RE = re.compile(r"""https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[a-z0-9-]+\.(?:internal|local|lan|corp))(?::\d+)?(?:/[^\s"'`]*)?""", re.I)
MAX_SOURCE_MAP_BYTES = 200 * 1024


def _line_no(text, pos):
    return text.count("\n", 0, pos) + 1


def _snippet(text, pos, length=120):
    start = max(0, pos - 40)
    end = min(len(text), pos + 80)
    snippet = re.sub(r"\s+", " ", text[start:end]).strip()
    return snippet[:length]


def run_jsanalysis(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context if isinstance(context, dict) else {}
    config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
    try:
        max_js_files = int(config.get("max_js_files", 10))
    except Exception:
        max_js_files = 10
    max_js_files = max(0, min(max_js_files, 25))
    errors = []
    homepage_text = ctx.get("homepage_text") or ""
    homepage_url = ctx.get("homepage_url") or ("https://" + domain + "/")
    jsapi = ctx.get("jsapi") if isinstance(ctx.get("jsapi"), dict) else {}

    # Visible endpoints: what the homepage / earlier jsapi pass already saw.
    visible = set()
    if isinstance(jsapi.get("endpoints"), dict):
        visible.update(jsapi["endpoints"].keys())
    visible.update(extract_endpoints(homepage_text).keys())

    # Collect JS files: homepage script srcs + any jsapi already recorded.
    js_urls = []
    for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", homepage_text, re.I):
        full = normalise_url(homepage_url, src)
        if full and same_host(full, domain) and full not in js_urls:
            js_urls.append(full)
    for url in jsapi.get("js_files") or []:
        if isinstance(url, str) and same_host(url, domain) and url not in js_urls:
            js_urls.append(url)
    js_urls = js_urls[:max_js_files]

    js_files = []
    js_texts = {}  # url -> text
    for url in js_urls:
        fetched = http_get(url, timeout=timeout, limiter=limiter)
        if not fetched["ok"]:
            errors.append("JS fetch failed %s: %s" % (url, fetched["error"]))
            js_files.append({"url": url, "size": 0, "status": fetched["status"]})
            continue
        body = fetched["text"] or ""
        js_texts[url] = body
        js_files.append({"url": url, "size": len(fetched["content"] or b""),
                         "status": fetched["status"]})

    # Webpack chunks: patterns inside the fetched JS, up to 5 more files.
    chunk_urls = []
    for url, body in list(js_texts.items()):
        if len(chunk_urls) >= 5:
            break
        for match in CHUNK_RE.finditer(body):
            candidate = normalise_url(url, match.group(1))
            if (candidate and same_host(candidate, domain)
                    and candidate not in js_urls and candidate not in chunk_urls):
                chunk_urls.append(candidate)
                if len(chunk_urls) >= 5:
                    break
    for url in chunk_urls:
        fetched = http_get(url, timeout=timeout, limiter=limiter)
        if not fetched["ok"]:
            errors.append("Chunk fetch failed %s: %s" % (url, fetched["error"]))
            js_files.append({"url": url, "size": 0, "status": fetched["status"],
                             "note": "webpack chunk"})
            continue
        js_texts[url] = fetched["text"] or ""
        js_files.append({"url": url, "size": len(fetched["content"] or b""),
                         "status": fetched["status"], "note": "webpack chunk"})

    # Extra JS text supplied in context (e.g. already-fetched by the CLI):
    # scanned like a fetched file, but never fetched or source-map probed.
    if isinstance(ctx.get("js_text"), str) and ctx["js_text"].strip():
        js_texts["<context js_text>"] = ctx["js_text"]

    # Source maps: <js>.map, parse "sources" only when small.
    source_maps = []
    for url in list(js_texts.keys()):
        if not url.startswith("http"):
            continue
        map_url = url + ".map"
        fetched = http_get(map_url, timeout=timeout, limiter=limiter)
        entry = {"js_url": url, "map_url": map_url, "found": False,
                 "status": fetched["status"], "sources": []}
        if fetched["ok"] and fetched["status"] == 200:
            entry["found"] = True
            if len(fetched["content"] or b"") < MAX_SOURCE_MAP_BYTES:
                try:
                    data = json.loads(fetched["text"])
                    if isinstance(data, dict) and isinstance(data.get("sources"), list):
                        entry["sources"] = [str(s)[:200] for s in data["sources"][:100]]
                except Exception as exc:
                    errors.append("Source map parse failed %s: %s" % (map_url, exc))
            else:
                entry["note"] = "map larger than 200KB, sources not parsed"
        elif not fetched["ok"]:
            errors.append("Source map check failed %s: %s" % (map_url, fetched["error"]))
        source_maps.append(entry)

    # Hidden endpoints / routes / params from all JS text (plus homepage text).
    all_js = "\n".join(js_texts.values())
    combined = homepage_text + "\n" + all_js
    found_endpoints = extract_endpoints(combined)
    hidden_endpoints = sorted(p for p in found_endpoints if p not in visible)
    routes = sorted({g for m in ROUTE_RE.finditer(combined) for g in m.groups() if g})
    params = {}
    for url in list(found_endpoints.keys()) + hidden_endpoints:
        try:
            for key, _v in parse_qsl(urlparse(url).query):
                params[key] = params.get(key, 0) + 1
        except Exception:
            continue
    # Params also declared in JS query strings (?name= patterns).
    for match in re.finditer(r"[?&]([A-Za-z0-9_]+)=", combined):
        params[match.group(1)] = params.get(match.group(1), 0) + 1

    # Secret hunt: generic patterns from jsapi plus AWS keys, private keys,
    # internal URLs. Every hit is redacted; only shape + location is kept.
    secret_hits = []
    for url, body in js_texts.items():
        for hit in extract_secrets(body, url):
            secret_hits.append({"file": url, "pattern": hit.get("kind", ""),
                                "redacted": hit.get("value", ""), "line": None})
        for pattern_name, pattern in (("aws_access_key_id", AWS_KEY_RE),
                                      ("private_key", PRIVATE_KEY_RE),
                                      ("internal_url", INTERNAL_URL_RE)):
            for match in pattern.finditer(body):
                secret_hits.append({"file": url, "pattern": pattern_name,
                                    "redacted": redact(match.group(0)),
                                    "line": _line_no(body, match.start())})
    for hit in extract_secrets(homepage_text, homepage_url):
        secret_hits.append({"file": homepage_url, "pattern": hit.get("kind", ""),
                            "redacted": hit.get("value", ""), "line": None})

    # Client logic: role checks, feature flags, hidden admin functions.
    # Scanned in fetched JS plus the homepage's own inline script text.
    role_checks, feature_flags, hidden_admin_functions = [], [], []
    logic_sources = list(js_texts.items())
    if homepage_text.strip():
        logic_sources.append((homepage_url, homepage_text))
    for url, body in logic_sources:
        for pattern, bucket in ((ROLE_RE, role_checks), (FLAG_RE, feature_flags),
                                (ADMIN_FN_RE, hidden_admin_functions)):
            seen = set()
            for match in pattern.finditer(body):
                snippet = _snippet(body, match.start())
                if snippet in seen:
                    continue
                seen.add(snippet)
                bucket.append({"file": url, "snippet": snippet[:120],
                               "line": _line_no(body, match.start())})

    status = "partial" if errors else "ok"
    note = ("%d JS files fetched (%d chunks), %d hidden endpoints, %d secret hits, "
            "%d source maps found" % (len(js_files), len(chunk_urls),
                                      len(hidden_endpoints), len(secret_hits),
                                      sum(1 for m in source_maps if m["found"])))
    if not js_files and not js_texts:
        status = "partial"
        note = "No JS files collected from homepage or context; " + note
    return {"js_files": js_files, "source_maps": source_maps,
            "hidden_endpoints": hidden_endpoints, "routes": routes,
            "params": params, "secret_hits": secret_hits,
            "role_checks": role_checks, "feature_flags": feature_flags,
            "hidden_admin_functions": hidden_admin_functions,
            "status": status, "note": note, "errors": errors}
