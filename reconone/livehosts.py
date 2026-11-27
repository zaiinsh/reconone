"""Live host and port scanning (Section 4).

Passive live-web probing always runs. Port scanning, non-standard web
ports and banner grabs are active-only. Screenshots are never done here:
they belong to the browser module.

1.2.0: the per-host live probes run in parallel (6 workers, shared
rate limiter staggering starts) because each dead host can stall for
seconds on its own; the port scan / banner grabs stay sequential.
"""
import json
import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .utils import http_get, extract_title, resolve_host

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1723,
                3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
NONSTANDARD_WEB_PORTS = [8080, 8443, 3000, 5000, 8000, 9000, 8888]
BANNER_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 6379: "Redis"}
MAX_HOSTS = 30


def _hosts_from_context(domain, context):
    """Homepage host first, then subdomains from context, deduped, capped."""
    hosts = [domain]
    ctx = context or {}
    assets = ctx.get("assets") or {}
    for key in ("subdomains",):
        for name in assets.get(key) or []:
            if isinstance(name, str) and name:
                hosts.append(name.strip().lower())
    for name in ctx.get("subdomains") or []:
        if isinstance(name, str) and name:
            hosts.append(name.strip().lower())
    home = ctx.get("homepage_url") or ""
    if home:
        try:
            host = urlparse(home).netloc.split(":")[0].lower()
            if host and host not in hosts:
                hosts.insert(0, host)
        except Exception:
            pass
    seen, out = set(), []
    for host in hosts:
        if host and host not in seen:
            seen.add(host)
            out.append(host)
    return out[:MAX_HOSTS]


def _probe_host(host, timeout, limiter, errors):
    """GET https://host/ with an http fallback; record status/title/etc."""
    for scheme in ("https", "http"):
        url = "%s://%s/" % (scheme, host)
        result = http_get(url, timeout=timeout, limiter=limiter)
        if result["ok"]:
            headers = {k.lower(): v for k, v in (result["headers"] or {}).items()}
            return {"host": host, "url": url, "status": result["status"],
                    "final_url": result["url"], "title": extract_title(result["text"]),
                    "content_length": len(result["content"] or b""),
                    "server": headers.get("server", ""),
                    "tech_hint": headers.get("server", "") or headers.get("x-powered-by", ""),
                    "error": None}
        last_error = result["error"]
    errors.append("live probe failed %s: %s" % (host, last_error))
    return {"host": host, "url": "https://%s/" % host, "status": None,
            "final_url": None, "title": "", "content_length": 0,
            "server": "", "tech_hint": "", "error": last_error}


def _httpx_probe(hosts, timeout, errors):
    """Merge httpx CLI results (-json) when installed; else return []."""
    if not shutil.which("httpx"):
        return [], "httpx not installed; built-in http_get only"
    try:
        proc = subprocess.run(
            ["httpx", "-json", "-silent", "-timeout", str(max(5, timeout))],
            input="\n".join("https://" + h for h in hosts),
            capture_output=True, text=True, timeout=60)
    except Exception as exc:
        errors.append("httpx run failed: %s" % exc)
        return [], "httpx run failed"
    merged = []
    for line in (proc.stdout or "").splitlines():
        try:
            item = json.loads(line)
        except Exception:
            continue
        merged.append({"host": urlparse(item.get("url", "")).netloc.split(":")[0],
                       "url": item.get("url", ""), "status": item.get("status_code"),
                       "final_url": item.get("final_url", item.get("url", "")),
                       "title": item.get("title", ""),
                       "content_length": item.get("content_length", 0),
                       "server": (item.get("tech") or [{}])[0] if item.get("tech") else "",
                       "tech_hint": ", ".join(item.get("tech") or []),
                       "error": None, "source": "httpx"})
    return merged, "httpx merged %d hosts" % len(merged)


def _parse_open_ports(text):
    ports = set()
    for match in re.finditer(r"(?:^|\s)(\d{1,5})/(?:tcp|udp)\s+open", text or "", re.M):
        try:
            port = int(match.group(1))
            if 1 <= port <= 65535:
                ports.add(port)
        except Exception:
            continue
    return sorted(ports)


def _wrapped_port_scan(ips, timeout, errors):
    """naabu / masscan / nmap if installed, limited to resolved IPs, top ports."""
    for tool, args in (
            ("naabu", ["-host"] + ips + ["-top-ports", "100", "-silent"]),
            ("masscan", ips + ["-p1-1000", "--rate", "100"]),
            ("nmap", ["-sV", "--top-ports", "50", "-T4"] + ips)):
        if shutil.which(tool):
            try:
                proc = subprocess.run([tool] + args, capture_output=True,
                                      text=True, timeout=120)
                out = (proc.stdout or "") + (proc.stderr or "")
                return {"status": "ok", "tool": tool, "ips": ips,
                        "open_ports": _parse_open_ports(out),
                        "raw": out[:2000],
                        "note": "%s scan completed" % tool}
            except Exception as exc:
                errors.append("%s scan failed: %s" % (tool, exc))
                return {"status": "failed", "tool": tool, "ips": ips,
                        "open_ports": [], "raw": "",
                        "note": "%s scan failed" % tool}
    return None


def _socket_port_scan(target, errors):
    """Limited built-in socket scan of COMMON_PORTS, 1s per port."""
    open_ports = []
    for port in COMMON_PORTS:
        try:
            with socket.create_connection((target, port), timeout=1):
                open_ports.append(port)
        except Exception:
            continue
    return open_ports


def _banner_grab(ip, port, errors):
    """Banner grab only: connect + recv up to 1024 bytes, 3s timeout."""
    try:
        with socket.create_connection((ip, port), timeout=3) as sock:
            sock.settimeout(3)
            try:
                data = sock.recv(1024)
            except Exception:
                data = b""
            text = data.decode("utf-8", errors="ignore").strip()
            return {"port": port, "service": BANNER_PORTS.get(port, "unknown"),
                    "banner": text[:200],
                    "error": None}
    except Exception as exc:
        return {"port": port, "service": BANNER_PORTS.get(port, "unknown"),
                "banner": "", "error": "%s: %s" % (type(exc).__name__, str(exc)[:120])}


def run_livehosts(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context or {}
    errors = []
    result = {"live_hosts": [], "port_scan": {}, "nonstandard_web_ports": {},
              "screenshots": {}, "service_banners": [],
              "status": "ok", "note": "", "errors": errors}
    hosts = _hosts_from_context(domain, ctx)
    # Passive live-web probing, always. Hosts are independent, so they
    # are probed in parallel (6 workers); order is preserved and each
    # probe still goes through the shared rate limiter.
    httpx_results, httpx_note = _httpx_probe(hosts, timeout, errors)
    by_host = {item.get("host"): item for item in httpx_results if item.get("host")}
    probe_hosts = [h for h in hosts if h not in by_host]
    probed = {}
    if probe_hosts:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = {pool.submit(_probe_host, host, timeout, limiter, []): host
                    for host in probe_hosts}
            for fut in futs:
                entry = fut.result()
                probed[futs[fut]] = entry
                if entry.get("error"):
                    errors.append("live probe failed %s: %s" % (futs[fut], entry["error"]))
    for host in hosts:
        if host in by_host:
            result["live_hosts"].append(by_host[host])
        else:
            result["live_hosts"].append(probed[host])
    live_count = sum(1 for h in result["live_hosts"] if h.get("status"))
    result["note"] = "Probed %d host(s), %d live; %s." % (len(hosts), live_count, httpx_note)

    # Port scan: active only.
    open_ports = []
    scan_ips = []
    if not active:
        result["port_scan"] = {"status": "skipped", "tool": None, "ips": [],
                               "open_ports": [],
                               "note": "Active only: run with --active"}
    else:
        dns = resolve_host(domain)
        scan_ips = dns["ips"]
        if dns["error"]:
            errors.append("DNS resolve failed for port scan: %s" % dns["error"])
        wrapped = _wrapped_port_scan(scan_ips, timeout, errors) if scan_ips else None
        if wrapped is not None:
            result["port_scan"] = wrapped
            open_ports = wrapped.get("open_ports") or []
        elif scan_ips:
            open_ports = _socket_port_scan(scan_ips[0], errors)
            result["port_scan"] = {"status": "ok", "tool": "builtin-socket",
                                   "ips": scan_ips, "open_ports": open_ports,
                                   "note": "No naabu/masscan/nmap found; built-in socket scan of %d ports" % len(COMMON_PORTS)}
        else:
            result["port_scan"] = {"status": "failed", "tool": None, "ips": [],
                                   "open_ports": [],
                                   "note": "No IP resolved; port scan not possible"}

    # Non-standard web ports: active only, else candidate list.
    if not active:
        result["nonstandard_web_ports"] = {
            "status": "skipped",
            "candidates": [{"port": p, "url": "https://%s:%d/" % (domain, p)}
                           for p in NONSTANDARD_WEB_PORTS],
            "probed": [],
            "note": "Active only: run with --active; candidate ports listed, not probed"}
    else:
        probed = []
        for port in NONSTANDARD_WEB_PORTS:
            entry = {"port": port, "url": None, "status": None, "title": "", "error": None}
            for scheme in ("https", "http"):
                url = "%s://%s:%d/" % (scheme, domain, port)
                res = http_get(url, timeout=timeout, limiter=limiter)
                if res["ok"]:
                    entry.update({"url": url, "status": res["status"],
                                  "title": extract_title(res["text"]), "error": None})
                    break
                entry.update({"url": url, "error": res["error"]})
            probed.append(entry)
        result["nonstandard_web_ports"] = {"status": "ok", "candidates": [],
                                           "probed": probed,
                                           "note": "Probed %d non-standard web ports" % len(probed)}

    # Screenshots: handled by the browser module, never here.
    config = ctx.get("config") or {}
    browser_requested = bool(config.get("browser") or ctx.get("browser"))
    if browser_requested:
        result["screenshots"] = {"status": "skipped",
                                 "note": "Screenshot capture is handled by the browser module; see browser result."}
    else:
        result["screenshots"] = {"status": "skipped",
                                 "note": "Browser not requested; run with --browser for screenshots"}

    # Service banners: active only, or for ports already known open.
    banner_ports = sorted(set(open_ports) & set(list(BANNER_PORTS) + open_ports))
    if active and scan_ips and banner_ports:
        for port in banner_ports:
            banner = _banner_grab(scan_ips[0], port, errors)
            if banner.get("banner"):
                result["service_banners"].append(banner)
            elif banner.get("error"):
                errors.append("banner grab failed %s:%d: %s" % (scan_ips[0], port, banner["error"]))
    elif not active:
        pass  # No banner grabs without an active scan / known-open ports.

    if errors:
        result["status"] = "partial"
    if not live_count and result["status"] == "ok":
        result["status"] = "partial"
        result["note"] += " No hosts responded."
    return result
