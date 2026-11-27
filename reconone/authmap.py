"""Authentication and application mapping: auth flows, roles, sessions, business flows.

GET-only discovery. Never attempts a login, never submits credentials, never
replays a token. A JWT-like string is only decoded at the header/payload
level (no signature check, no cracking) and the token itself is redacted.
"""
import base64
import json
import re

from .utils import http_get, parallel_map, redact, esc, extract_title, resolve_host, same_host, normalise_url

AUTH_PATHS = ["/login", "/register", "/signup", "/forgot-password",
              "/reset-password", "/mfa", "/2fa", "/sso", "/oauth", "/auth",
              "/login/oauth", "/saml", "/.well-known/openid-configuration"]
ROLE_WORDS = ["admin", "owner", "member", "user", "guest", "superuser",
              "moderator", "editor", "viewer", "billing"]
JWT_RE = re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
BUSINESS_FLOWS = [
    ("payments", ["pay", "payment", "checkout", "billing", "invoice", "subscription"]),
    ("invitations", ["invite", "invitation", "join", "team-invite"]),
    ("file_sharing", ["share", "upload", "file", "download", "attachment"]),
    ("registration", ["register", "signup", "onboard", "create-account"]),
    ("password_reset", ["reset", "forgot", "recover", "change-password"]),
]


def _decode_jwt_part(part):
    try:
        padded = part + "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _parse_cookies(headers):
    cookies = []
    for key, value in (headers or {}).items():
        if key.lower() != "set-cookie":
            continue
        for chunk in str(value).split(","):
            head = chunk.strip().split(";", 1)[0]
            name = head.split("=", 1)[0].strip()
            if not name:
                continue
            flags = chunk.lower()
            cookies.append({"name": name,
                            "secure": "secure" in flags,
                            "httponly": "httponly" in flags,
                            "samesite": ("lax" if "samesite=lax" in flags
                                         else "strict" if "samesite=strict" in flags
                                         else "none" if "samesite=none" in flags
                                         else "")})
    seen = set()
    unique = []
    for cookie in cookies:
        if cookie["name"] not in seen:
            seen.add(cookie["name"])
            unique.append(cookie)
    return unique


def _infer_token_type(name, headers_text, js_text):
    lowered = name.lower()
    if "jwt" in lowered or "bearer" in lowered or "access_token" in lowered:
        return "jwt/bearer (name evidence only)"
    if "session" in lowered or "sess" in lowered:
        return "session cookie (name evidence only)"
    if "csrf" in lowered or "xsrf" in lowered:
        return "csrf token (name evidence only)"
    return "unknown (name gives no token-type evidence)"


def run_authmap(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context if isinstance(context, dict) else {}
    errors = []
    homepage_text = ctx.get("homepage_text") or ""
    homepage_url = ctx.get("homepage_url") or ("https://" + domain + "/")
    jsapi = ctx.get("jsapi") if isinstance(ctx.get("jsapi"), dict) else {}
    assets = ctx.get("assets") if isinstance(ctx.get("assets"), dict) else {}
    business = ctx.get("business") if isinstance(ctx.get("business"), dict) else {}

    # Flow discovery: GET only, record status + title. Independent
    # paths, probed in parallel; results stay in AUTH_PATHS order.
    def _auth_probe(path):
        url = "https://" + domain + path
        result = http_get(url, timeout=timeout, limiter=limiter)
        entry = {"path": path, "url": url, "status": result["status"],
                 "title": extract_title(result["text"]) if result["ok"] else ""}
        if not result["ok"]:
            entry["error"] = result["error"]
            errors.append("auth probe failed %s: %s" % (url, result["error"]))
        return entry

    auth_flows = [e for e in parallel_map(_auth_probe, AUTH_PATHS) if e is not None]

    # Roles: business context + JS role checks in context + page text.
    roles = []
    seen_roles = set()

    def _add_role(name, evidence):
        if name and name not in seen_roles:
            seen_roles.add(name)
            roles.append({"role": name, "evidence": evidence})

    for role in business.get("roles") or []:
        _add_role(str(role), "business context")
    jsanalysis = ctx.get("jsanalysis") if isinstance(ctx.get("jsanalysis"), dict) else {}
    for check in jsanalysis.get("role_checks") or []:
        snippet = check.get("snippet", "") if isinstance(check, dict) else str(check)
        for word in ROLE_WORDS:
            if word in snippet.lower():
                _add_role(word, "JS role check: %s" % snippet[:120])
    lowered_page = homepage_text.lower()
    for word in ROLE_WORDS:
        if word in lowered_page:
            _add_role(word, "mentioned in homepage text")

    # Session handling: Set-Cookie flags + token-type inference from names.
    homepage = assets.get("homepage") if isinstance(assets.get("homepage"), dict) else {}
    headers = homepage.get("headers") if isinstance(homepage.get("headers"), dict) else {}
    if not headers and isinstance(ctx.get("headers"), dict):
        headers = ctx["headers"]
    cookies = _parse_cookies(headers)
    headers_text = " ".join("%s: %s" % (k, v) for k, v in headers.items())
    js_text = ""
    if isinstance(ctx.get("js_text"), str):
        js_text = ctx["js_text"]
    session = {"cookies": [], "token_type": "not observed",
               "jwt": None, "note": "No session token observed in homepage headers or JS."}
    for cookie in cookies:
        entry = dict(cookie)
        entry["token_type"] = _infer_token_type(cookie["name"], headers_text, js_text)
        session["cookies"].append(entry)
    # JWT-like token: decode header + payload JSON only, redact the token.
    jwt_text = headers_text + "\n" + homepage_text + "\n" + js_text
    match = JWT_RE.search(jwt_text)
    if match:
        token = match.group(1)
        header = _decode_jwt_part(token.split(".")[0])
        payload = _decode_jwt_part(token.split(".")[1])
        session["jwt"] = {"token": redact(token),
                          "alg": (header or {}).get("alg", ""),
                          "typ": (header or {}).get("typ", ""),
                          "exp": (payload or {}).get("exp", ""),
                          "note": "header and payload decoded only; signature not checked, token not replayed"}
        session["token_type"] = "jwt (header/payload decoded)"
        session["note"] = "JWT-like token observed; header and payload decoded only."
    elif cookies:
        session["token_type"] = session["cookies"][0]["token_type"]
        session["note"] = "Session cookies observed; token type inferred from cookie names only."

    # Business-logic flows: only from endpoint names actually found.
    endpoint_names = []
    if isinstance(jsapi.get("endpoints"), dict):
        endpoint_names.extend(jsapi["endpoints"].keys())
    if isinstance(ctx.get("urls"), dict):
        endpoint_names.extend(str(u) for u in ctx["urls"].get("crawled") or [])
    lifecycle = business.get("lifecycle_states") or []
    business_flows = []
    for flow, keywords in BUSINESS_FLOWS:
        matched = sorted({ep for ep in endpoint_names
                          if any(k in ep.lower() for k in keywords)})
        if matched:
            business_flows.append({"flow": flow, "endpoints": matched[:20],
                                   "note": "endpoints with matching names found; flow not tested"})
        else:
            business_flows.append({"flow": flow, "endpoints": [],
                                   "note": "not observed"})

    status = "partial" if errors else "ok"
    note = ("%d auth endpoints probed, %d roles recorded, %d session cookies, "
            "%d business flows with endpoint evidence"
            % (len(auth_flows), len(roles), len(session["cookies"]),
               sum(1 for f in business_flows if f["endpoints"])))
    return {"auth_flows": auth_flows, "roles": roles, "session": session,
            "business_flows": business_flows, "status": status,
            "note": note, "errors": errors}
