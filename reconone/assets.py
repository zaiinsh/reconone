"""Passive asset discovery: crt.sh, DNS, TLS, headers, robots, sitemap.

1.2.0: crt.sh is queried with one short retry (8s) and, when it fails,
falls back to CertSpotter and BufferOver CT/DNS sources instead of
leaving subdomains empty. TLS no longer uses a raw socket alone: in a
proxied environment a raw socket to :443 receives an HTTP proxy reply
(SSL WRONG_VERSION_NUMBER), so on direct failure it retries through an
HTTP CONNECT tunnel to the configured proxy, which is how requests
itself reaches the host. Every fallback is recorded honestly.
"""
import base64
import json
import os
import re
import socket
import ssl
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

from .utils import http_get, http_get_with_retry, resolve_host, extract_title

COMMON_SUBDOMAINS = ["www", "api", "app", "admin", "mail", "blog", "dev", "staging",
                     "test", "portal", "cdn", "static", "support", "docs", "status",
                     "m", "products"]


def _parse_sitemap_urls(text):
    urls = []
    try:
        root = ET.fromstring(text)
        for elem in root.iter():
            if elem.tag.endswith("loc") and elem.text:
                urls.append(elem.text.strip())
    except Exception:
        urls.extend(re.findall(r"https?://[^\s\"'<>]+", text or ""))
    return sorted(set(urls))[:100]


def _tech_from_headers(headers):
    tech = []
    server = headers.get("Server", "")
    if server:
        tech.append("Server: %s" % server)
    for key in ("X-Powered-By", "X-AspNet-Version", "X-Generator"):
        if headers.get(key):
            tech.append("%s: %s" % (key, headers[key]))
    set_cookie = headers.get("Set-Cookie", "")
    if "cloudflare" in set_cookie.lower() or "cf-ray" in str(headers).lower():
        tech.append("Cloudflare (header evidence)")
    if not tech:
        tech.append("No identifying server header found")
    return tech


def _tls_via_connect_proxy(domain, timeout=5):
    """TLS cert via an HTTP CONNECT tunnel to the env proxy.

    Returns the same dict shape as _tls_info, or {"ok": False, ...} with
    the proxy error. Proxy credentials from the environment are used
    only for the Proxy-Authorization header and are never logged or
    included in any error string.
    """
    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or \
        os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or ""
    if not proxy_url:
        return {"ok": False, "subject": "", "issuer": "", "not_after": "",
                "sans": [], "error": "no proxy configured in environment",
                "method": "proxy-CONNECT (no proxy)"}
    try:
        parts = urlparse(proxy_url)
        proxy_host, proxy_port = parts.hostname, parts.port or 3128
        if not proxy_host:
            raise ValueError("proxy URL has no host")
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
            req = "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n" % (domain, domain)
            if parts.username:
                import urllib.parse as _up
                creds = _up.unquote(parts.username or "")
                if parts.password:
                    creds += ":" + _up.unquote(parts.password)
                req += "Proxy-Authorization: Basic %s\r\n" % base64.b64encode(creds.encode()).decode()
            req += "\r\n"
            sock.sendall(req.encode())
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            status_line = buf.decode(errors="replace").splitlines()[0] if buf else ""
            if " 200" not in status_line:
                return {"ok": False, "subject": "", "issuer": "", "not_after": "",
                        "sans": [], "error": "proxy CONNECT refused: %s" % status_line[:120],
                        "method": "proxy-CONNECT"}
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname=domain) as wrapped:
                cert = wrapped.getpeercert()
        subject = dict(item[0] for item in cert.get("subject", []))
        issuer = dict(item[0] for item in cert.get("issuer", []))
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        return {"ok": True, "subject": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName", "") or issuer.get("commonName", ""),
                "not_after": cert.get("notAfter", ""), "sans": sorted(set(sans))[:50],
                "error": None, "method": "proxy-CONNECT"}
    except Exception as exc:
        return {"ok": False, "subject": "", "issuer": "", "not_after": "",
                "sans": [], "error": "%s: %s" % (type(exc).__name__, str(exc)[:200]),
                "method": "proxy-CONNECT"}


def _tls_info(domain, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as wrapped:
                cert = wrapped.getpeercert()
        subject = dict(item[0] for item in cert.get("subject", []))
        issuer = dict(item[0] for item in cert.get("issuer", []))
        sans = []
        for key, value in cert.get("subjectAltName", []):
            if key == "DNS":
                sans.append(value)
        return {"ok": True, "subject": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName", "") or issuer.get("commonName", ""),
                "not_after": cert.get("notAfter", ""), "sans": sorted(set(sans))[:50],
                "error": None, "method": "direct socket"}
    except Exception as exc:
        direct_error = "%s: %s" % (type(exc).__name__, str(exc)[:200])
        # A raw socket fails in proxied environments (the proxy answers
        # HTTP on :443, hence SSL WRONG_VERSION_NUMBER). Retry through
        # the proxy with CONNECT, exactly as requests does.
        proxied = _tls_via_connect_proxy(domain, timeout=timeout)
        if proxied["ok"]:
            return proxied
        return {"ok": False, "subject": "", "issuer": "", "not_after": "",
                "sans": [],
                "error": "direct TLS failed (%s); proxy-CONNECT TLS failed (%s)"
                         % (direct_error, proxied["error"]),
                "method": "direct socket + proxy-CONNECT (both failed)"}


def _names_from_ct_json(entries, domain):
    """Extract in-scope DNS names from a crt.sh-style JSON list."""
    names = set()
    valid_name = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower()
            if name and "*" not in name and "@" not in name and " " not in name:
                if name == domain or name.endswith("." + domain):
                    if valid_name.match(name):
                        names.add(name)
    return names


def _ct_subdomains(domain, timeout, limiter, errors, _get=None):
    """CT subdomains from crt.sh, CertSpotter and BufferOver, unioned.

    The three sources are queried in parallel (each with one short
    retry at 8s) and their in-scope names are merged: no single source
    covers everything (crt.sh can 404/time out in a proxied VM while
    CertSpotter answers, and vice versa), so first-success-wins would
    silently drop names another source has. Returns (names, source
    description). Never raises; a source that fails is recorded in
    errors and the others still contribute. ``_get`` is the fetch
    callable (defaults to this module's http_get).
    """
    from concurrent.futures import ThreadPoolExecutor

    fetch = _get or http_get
    short = min(timeout, 8)

    def _crt():
        crt = http_get_with_retry("https://crt.sh/?q=%25." + domain + "&output=json",
                                  timeout=short, limiter=limiter, retries=1, _get=fetch)
        if crt["ok"] and crt["status"] == 200:
            try:
                return _names_from_ct_json(json.loads(crt["text"]), domain), "crt.sh", None
            except Exception as exc:
                return set(), "crt.sh", "crt.sh parse failed: %s" % exc
        return set(), "crt.sh", "crt.sh failed: %s" % (crt["error"] or ("HTTP %s" % crt["status"]))

    def _certspotter():
        # CertSpotter paginates issuances (Link: rel="next" with a
        # cursor); the first page alone is a small, unstable subset, so
        # follow up to 3 pages and union the dns_names.
        names = set()
        url = ("https://api.certspotter.com/v1/issuances?domain=%s"
               "&include_subdomains=true&expand=dns_names" % domain)
        for _page in range(3):
            resp = http_get_with_retry(url, timeout=short, limiter=limiter,
                                       retries=1, _get=fetch)
            if not (resp["ok"] and resp["status"] == 200):
                return set(), "CertSpotter", "CertSpotter failed: %s" % (
                    resp["error"] or ("HTTP %s" % resp["status"]))
            try:
                for item in json.loads(resp["text"]):
                    for name in item.get("dns_names", []) or []:
                        name = str(name).strip().lower()
                        if (name == domain or name.endswith("." + domain)) and "*" not in name:
                            names.add(name)
            except Exception as exc:
                return set(), "CertSpotter", "CertSpotter parse failed: %s" % exc
            nxt = ""
            link = (resp.get("headers") or {}).get("Link") or (resp.get("headers") or {}).get("link") or ""
            for part in link.split(","):
                if 'rel="next"' in part:
                    nxt = part.split(";")[0].strip().strip("<>")
            if not nxt:
                break
            url = nxt
        if names:
            return names, "CertSpotter", None
        return set(), "CertSpotter", "CertSpotter returned no in-scope names"

    def _bufferover():
        resp = http_get_with_retry("https://dns.bufferover.run/dns?q=.%s" % domain,
                                   timeout=short, limiter=limiter, retries=1, _get=fetch)
        if resp["ok"] and resp["status"] == 200:
            try:
                data = json.loads(resp["text"])
                names = set()
                for key in (data.get("FDNS_A") or {}):
                    host = str(key).strip().lower().rstrip(".")
                    if host == domain or host.endswith("." + domain):
                        names.add(host)
                if names:
                    return names, "BufferOver", None
                return set(), "BufferOver", "BufferOver returned no in-scope names"
            except Exception as exc:
                return set(), "BufferOver", "BufferOver parse failed: %s" % exc
        return set(), "BufferOver", "BufferOver failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"]))

    names, ok_sources = set(), []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for found, label, err in pool.map(lambda fn: fn(), (_crt, _certspotter, _bufferover)):
            if err:
                errors.append(err)
            if found:
                names.update(found)
                ok_sources.append("%s (%d)" % (label, len(found)))
    if names:
        source = "union of " + ", ".join(ok_sources)
        if len(ok_sources) < 3:
            source += "; other CT source(s) failed, see errors"
        return names, source
    return set(), "crt.sh + CertSpotter + BufferOver (all failed, see errors)"


def run_assets(domain, timeout=15, limiter=None):
    result = {"domain": domain, "subdomains": [], "subdomain_source": "",
              "ips": [], "dns_error": None, "tls": {}, "homepage": {},
              "robots": "", "sitemap_urls": [], "tech_stack": [],
              "status": "ok", "errors": []}
    # crt.sh, no key needed; one short retry, then CT fallbacks.
    names, source = _ct_subdomains(domain, timeout, limiter, result["errors"])
    result["subdomains"] = sorted(names)
    result["subdomain_source"] = source
    dns = resolve_host(domain)
    result["ips"] = dns["ips"]
    result["dns_error"] = dns["error"]
    if dns["error"]:
        result["errors"].append("DNS: %s" % dns["error"])
    result["tls"] = _tls_info(domain)
    if not result["tls"]["ok"]:
        result["errors"].append("TLS: %s" % result["tls"]["error"])
    # Common subdomains, limited list, DNS only, no port scan.
    found_common = []
    for sub in COMMON_SUBDOMAINS:
        host = sub + "." + domain
        if host in result["subdomains"]:
            found_common.append(host)
            continue
        probe = resolve_host(host)
        if probe["ok"] and probe["ips"]:
            found_common.append(host)
    result["subdomains"] = sorted(set(result["subdomains"]) | set(found_common) | {domain})
    # Homepage, headers, robots, sitemap.
    home = http_get("https://" + domain + "/", timeout=timeout, limiter=limiter)
    if not home["ok"]:
        home = http_get("http://" + domain + "/", timeout=timeout, limiter=limiter)
    result["homepage"] = {
        "url": home["url"], "status": home["status"], "ok": home["ok"],
        "error": home["error"], "title": extract_title(home["text"]) if home["ok"] else "",
        "headers": home["headers"] if home["ok"] else {},
    }
    if home["ok"]:
        result["tech_stack"] = _tech_from_headers(home["headers"])
    else:
        result["errors"].append("homepage fetch failed: %s" % home["error"])
    robots = http_get("https://" + domain + "/robots.txt", timeout=timeout, limiter=limiter)
    if robots["ok"] and robots["status"] == 200:
        result["robots"] = robots["text"][:4000]
    sitemap = http_get("https://" + domain + "/sitemap.xml", timeout=timeout, limiter=limiter)
    if sitemap["ok"] and sitemap["status"] == 200:
        result["sitemap_urls"] = _parse_sitemap_urls(sitemap["text"])
    if result["errors"]:
        result["status"] = "partial"
    return result
