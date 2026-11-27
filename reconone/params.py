"""Parameter and input discovery: hidden params, forms, inputs, cookies, headers.

Passive by default. No payload is ever sent; input points are recorded as
"noted, not exploited". Arjun/x8 fuzzing runs only when active=True and the
tool is installed, on the homepage URL only, with a 60s timeout.
"""
import re
import shutil
import subprocess
from urllib.parse import urlparse, parse_qsl

from .utils import http_get, redact, esc, extract_title, resolve_host, same_host, normalise_url

FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"""([A-Za-z0-9_-]+)\s*=\s*["']([^"']*)["']""")
UPLOAD_RE = re.compile(r"(upload|file)", re.I)
SEARCH_RE = re.compile(r"\b(q|query|search|keyword|term)\b", re.I)
REDIRECT_RE = re.compile(r"\b(redirect|returnUrl|return_url|callback|next|url|continue|dest|destination)\b", re.I)


def _parse_attrs(tag_attrs):
    return {k.lower(): v for k, v in ATTR_RE.findall(tag_attrs or "")}


def _parse_forms(homepage_text):
    forms = []
    for match in FORM_RE.finditer(homepage_text or ""):
        attrs = _parse_attrs(match.group(1))
        body = match.group(2)
        inputs = []
        for imatch in INPUT_RE.finditer(body):
            iattrs = _parse_attrs(imatch.group(1))
            inputs.append({"name": iattrs.get("name", ""),
                           "type": iattrs.get("type", "text"),
                           "hidden": iattrs.get("type", "").lower() == "hidden",
                           "value": iattrs.get("value", "")[:80]})
        forms.append({"action": attrs.get("action", ""),
                      "method": (attrs.get("method", "get") or "get").upper(),
                      "inputs": inputs})
    return forms


def _param_fuzz(domain, homepage_url, timeout, active):
    """Arjun/x8 wrapper. Skipped unless active and a tool is installed."""
    if not active:
        return {"status": "skipped",
                "note": "Active only with Arjun/x8 installed, or not active"}
    tool = shutil.which("arjun") or shutil.which("x8")
    if not tool:
        return {"status": "skipped",
                "note": "Active only with Arjun/x8 installed, or not active"}
    try:
        cmd = [tool, "-u", homepage_url] if "arjun" in tool else [tool, "-u", homepage_url]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        found = sorted(set(re.findall(r"[?&]([A-Za-z0-9_]+)=", proc.stdout or "")))
        return {"status": "ok" if proc.returncode == 0 else "partial",
                "tool": tool, "params": found,
                "note": "ran %s on homepage URL only (60s cap)" % tool}
    except subprocess.TimeoutExpired:
        return {"status": "partial", "tool": tool, "params": [],
                "note": "Arjun/x8 timed out after 60s on homepage URL only"}
    except Exception as exc:
        return {"status": "failed", "tool": tool, "params": [],
                "note": "Arjun/x8 run failed: %s" % str(exc)[:200]}


def run_params(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context if isinstance(context, dict) else {}
    errors = []
    homepage_text = ctx.get("homepage_text") or ""
    homepage_url = ctx.get("homepage_url") or ("https://" + domain + "/")
    jsapi = ctx.get("jsapi") if isinstance(ctx.get("jsapi"), dict) else {}
    assets = ctx.get("assets") if isinstance(ctx.get("assets"), dict) else {}

    # Hidden parameters: jsapi params + homepage forms + JS query strings.
    hidden_params = []
    seen_params = set()

    def _add_param(name, source):
        if name and name not in seen_params:
            seen_params.add(name)
            hidden_params.append({"name": name, "source": source})

    if isinstance(jsapi.get("params"), dict):
        for name in jsapi["params"]:
            _add_param(name, "jsapi")
    # Query strings anywhere in the homepage / JS text.
    js_text = ""
    if isinstance(ctx.get("js_text"), str):
        js_text = ctx["js_text"]
    combined = homepage_text + "\n" + js_text
    for match in re.finditer(r"[?&]([A-Za-z0-9_]+)=", combined):
        _add_param(match.group(1), "query string in page/JS")

    # Forms and hidden inputs.
    forms = _parse_forms(homepage_text)
    hidden_inputs = []
    for form in forms:
        for inp in form["inputs"]:
            _add_param(inp["name"], "form field (%s)" % form["action"] or "form field")
            if inp["hidden"]:
                hidden_inputs.append({"name": inp["name"],
                                      "form_action": form["action"],
                                      "value": inp["value"]})

    # Cookies and custom headers from the homepage response headers in context.
    cookies, custom_headers = [], []
    homepage = assets.get("homepage") if isinstance(assets.get("homepage"), dict) else {}
    headers = homepage.get("headers") if isinstance(homepage.get("headers"), dict) else {}
    if not headers and isinstance(ctx.get("headers"), dict):
        headers = ctx["headers"]
    for key, value in headers.items():
        if key.lower() == "set-cookie":
            for part in str(value).split(","):
                name = part.strip().split(";", 1)[0].split("=", 1)[0].strip()
                if name and name not in cookies:
                    cookies.append(name)
        elif key.lower().startswith("x-"):
            custom_headers.append({"name": key, "value": str(value)[:120]})

    # Upload / search / redirect / callback params, with where they were found.
    upload_search_redirect_params = []
    seen_special = set()
    for label, pattern in (("upload", UPLOAD_RE), ("search", SEARCH_RE),
                           ("redirect_callback", REDIRECT_RE)):
        for match in pattern.finditer(combined):
            name = match.group(1) if match.groups() else match.group(0)
            key = (label, name.lower())
            if key in seen_special:
                continue
            seen_special.add(key)
            upload_search_redirect_params.append(
                {"kind": label, "param": name, "endpoint": homepage_url,
                 "note": "found in page/JS text; noted, not exploited"})
    for form in forms:
        for inp in form["inputs"]:
            name = inp["name"]
            for label, pattern in (("upload", UPLOAD_RE), ("search", SEARCH_RE),
                                   ("redirect_callback", REDIRECT_RE)):
                if pattern.search(name) and (label, name.lower()) not in seen_special:
                    seen_special.add((label, name.lower()))
                    upload_search_redirect_params.append(
                        {"kind": label, "param": name,
                         "endpoint": form["action"] or homepage_url,
                         "note": "form field; noted, not exploited"})

    # Input points: every form field, search box, and URL param found.
    input_points = []
    for form in forms:
        for inp in form["inputs"]:
            input_points.append({"kind": "form field", "name": inp["name"],
                                 "type": inp["type"],
                                 "endpoint": form["action"] or homepage_url,
                                 "note": "noted, not exploited"})
    for name in seen_params:
        if not any(p["name"] == name for p in input_points):
            input_points.append({"kind": "url param", "name": name,
                                 "type": "query",
                                 "endpoint": homepage_url,
                                 "note": "noted, not exploited"})

    param_fuzz = _param_fuzz(domain, homepage_url, timeout, active)

    status = "partial" if errors else "ok"
    note = ("%d hidden params, %d forms, %d hidden inputs, %d input points; "
            "param fuzzing %s" % (len(hidden_params), len(forms),
                                  len(hidden_inputs), len(input_points),
                                  param_fuzz["status"]))
    return {"hidden_params": hidden_params, "forms": forms,
            "hidden_inputs": hidden_inputs, "cookies": cookies,
            "custom_headers": custom_headers,
            "upload_search_redirect_params": upload_search_redirect_params,
            "input_points": input_points, "param_fuzz": param_fuzz,
            "status": status, "note": note, "errors": errors}
