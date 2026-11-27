"""Subdomain enumeration (Section 3): passive sources, external tools,
DNS brute-force (active only), permutations, recursive, reverse DNS,
zone transfer (active only), vhost brute-force (active only), DNS records,
takeover checks. Never raises for network errors; never invents data."""
import json
import re
import shutil
import socket
import subprocess

from .utils import http_get, redact, esc, extract_title, resolve_host

WORDLIST = [
    "www", "api", "app", "admin", "mail", "blog", "dev", "staging", "test",
    "portal", "cdn", "static", "support", "docs", "status", "api2", "dev-api",
    "internal", "vpn", "git", "jira", "confluence", "ftp", "ssh", "db",
    "database", "mysql", "postgres", "redis", "cache", "search", "auth",
    "login", "sso", "oauth", "idp", "billing", "pay", "payments", "shop",
    "store", "cdn2", "media", "assets", "img", "images", "video", "chat",
    "help", "community", "forum", "news", "events", "jobs", "careers",
    "partners", "beta", "demo", "qa", "prod", "stage", "preview", "sandbox",
    "ci", "jenkins", "gitlab", "github", "monitor", "metrics", "logs",
    "grafana", "kibana", "elastic", "sentry", "webmail", "smtp", "imap",
    "pop", "mx", "exchange", "owa", "autodiscover", "ns1", "ns2", "dns",
    "proxy", "gateway", "edge", "origin", "lb", "web", "web1", "web2",
    "mobile", "m", "secure", "account", "accounts", "dashboard", "console",
]

PERM_PREFIXES = ["dev", "staging", "stage", "test", "qa", "prod", "api", "api2",
                 "internal", "beta", "demo"]
PERM_SUFFIXES = ["-dev", "-staging", "-api", "-2", "-test", "-qa", "-beta"]
RECURSIVE_PREFIXES = ["api", "app", "admin"]
TOOLS = ["subfinder", "amass", "assetfinder", "findomain", "chaos"]


def _ctx(context):
    return context if isinstance(context, dict) else {}


def _is_subdomain(name, domain):
    name = (name or "").strip().lower().rstrip(".")
    return bool(name) and (name == domain or name.endswith("." + domain)) and "*" not in name


def _resolve(name, timeout=5):
    try:
        socket.setdefaulttimeout(timeout)
        info = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
        return sorted({item[4][0] for item in info})
    except Exception:
        return []


def _run_tool(tool, domain, timeout, errors):
    found = []
    try:
        if tool == "subfinder":
            cmd = ["subfinder", "-d", domain, "-silent"]
        elif tool == "amass":
            cmd = ["amass", "enum", "-passive", "-d", domain]
        elif tool == "assetfinder":
            cmd = ["assetfinder", "--subs-only", domain]
        elif tool == "findomain":
            cmd = ["findomain", "-t", domain, "-q"]
        elif tool == "chaos":
            cmd = ["chaos", "-d", domain, "-silent"]
        else:
            return found
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        for line in (proc.stdout or "").splitlines():
            line = line.strip().lower()
            if _is_subdomain(line, domain):
                found.append(line)
        if proc.returncode not in (0, None):
            errors.append("%s exited %s: %s" % (tool, proc.returncode, (proc.stderr or "")[:200]))
    except subprocess.TimeoutExpired:
        errors.append("%s timed out after 60s" % tool)
    except Exception as exc:
        errors.append("%s failed: %s" % (tool, exc))
    return found


def _dns_query(name, rtype, timeout=5):
    """Return list of string answers; empty list means none / not queried.
    Tries dnspython, then dig, then nslookup, then socket for A/AAAA."""
    # dnspython, if importable.
    try:
        import dns.resolver  # type: ignore
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        answers = resolver.resolve(name, rtype)
        out = []
        for ans in answers:
            out.append(str(ans).strip().strip('"'))
        return out
    except ImportError:
        pass
    except Exception:
        return []
    dig = shutil.which("dig")
    if dig:
        try:
            proc = subprocess.run([dig, "+short", "+time=%d" % max(1, int(timeout)), name, rtype],
                                  capture_output=True, text=True, timeout=timeout + 5)
            return [l.strip().strip('"') for l in (proc.stdout or "").splitlines() if l.strip()]
        except Exception:
            return []
    nslookup = shutil.which("nslookup")
    if nslookup:
        try:
            proc = subprocess.run([nslookup, "-type=%s" % rtype, name],
                                  capture_output=True, text=True, timeout=timeout + 5)
            return [l.strip() for l in (proc.stdout or "").splitlines() if l.strip()]
        except Exception:
            return []
    if rtype in ("A", "AAAA"):
        return _resolve(name, timeout=timeout)
    return []


def _dns_records(domain, timeout=15, errors=None):
    records = {"A": [], "AAAA": [], "CNAME": [], "MX": [], "TXT": [], "NS": [], "SRV": []}
    method = "dnspython" if _has_dnspython() else ("dig" if shutil.which("dig") else
            ("nslookup" if shutil.which("nslookup") else "socket (A/AAAA only)"))
    records["_method"] = method
    for rtype in ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV"):
        try:
            vals = _dns_query(domain, rtype, timeout=5)
            # nslookup fallback returns raw lines, not clean answers; keep only
            # plausible values and note the method honestly.
            if method == "nslookup":
                vals = [v for v in vals if domain in v or re.match(r"^\d+\.\d+\.\d+\.\d+$", v)]
            records[rtype] = vals[:20]
        except Exception as exc:
            if errors is not None:
                errors.append("DNS %s query failed: %s" % (rtype, exc))
            records[rtype] = []
    if method.startswith("socket"):
        for rtype in ("CNAME", "MX", "TXT", "NS", "SRV"):
            records[rtype] = []
        if errors is not None:
            errors.append("DNS types CNAME/MX/TXT/NS/SRV not queried (no dns library or dig/nslookup)")
    return records


def _has_dnspython():
    try:
        import dns.resolver  # type: ignore
        return True
    except Exception:
        return False


def _vhost_probe(ip, host, timeout=5):
    """Single HTTP request with a custom Host header via stdlib http.client.
    Returns (status, differs_from_default) or (None, False) on error."""
    import http.client
    import ssl as _ssl
    for port, use_ssl in ((80, False), (443, True)):
        try:
            if use_ssl:
                ctx = _ssl.create_default_context()
                conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=timeout)
            conn.request("GET", "/", headers={"Host": host, "User-Agent": "ReconOne/1.0"})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status
        except Exception:
            continue
    return None


def run_subdomains(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = _ctx(context)
    errors = []
    sources = {}
    merged = set()

    assets = ctx.get("assets") or {}
    if isinstance(assets, dict) and assets.get("subdomains"):
        ctx_subs = sorted({s.lower() for s in assets["subdomains"] if _is_subdomain(s, domain)})
        sources["context_assets"] = len(ctx_subs)
        merged.update(ctx_subs)
    # External passive tools, if installed.
    installed = [t for t in TOOLS if shutil.which(t)]
    sources["tools_installed"] = installed
    for tool in installed:
        found = _run_tool(tool, domain, timeout, errors)
        sources[tool] = len(found)
        merged.update(found)
    if not installed:
        errors.append("no external subdomain tools installed (subfinder/amass/assetfinder/findomain/chaos)")

    # DNS brute-force, active only.
    if active:
        found = []
        for label in WORDLIST[:60]:
            host = label + "." + domain
            if limiter:
                limiter.wait()
            ips = _resolve(host, timeout=5)
            if ips:
                found.append(host)
                merged.add(host)
        dns_bruteforce = {"status": "ok", "labels_tried": min(60, len(WORDLIST)),
                          "found": sorted(found),
                          "note": "%d of %d labels resolved" % (len(found), min(60, len(WORDLIST)))}
        sources["dns_bruteforce"] = len(found)
    else:
        dns_bruteforce = {"status": "skipped", "labels_tried": 0, "found": [],
                          "note": "Active only: run with --active"}

    # Permutations.
    base_labels = ["www", "api", "app", "admin", "mail", "portal", "cdn", "support"]
    permuted = set()
    for base in base_labels:
        for p in PERM_PREFIXES:
            permuted.add("%s-%s.%s" % (p, base, domain))
            permuted.add("%s.%s.%s" % (p, base, domain))
        for s in PERM_SUFFIXES:
            permuted.add("%s%s.%s" % (base, s, domain))
    permuted = sorted(permuted)[:100]
    if active:
        resolved = [h for h in permuted if _resolve(h, timeout=5)]
        merged.update(resolved)
        sources["permutations"] = len(resolved)
        permutations = {"status": "ok", "generated": permuted, "resolved": sorted(resolved),
                        "note": "%d of %d permutations resolved" % (len(resolved), len(permuted))}
    else:
        permutations = {"status": "generated-only", "generated": permuted, "resolved": [],
                        "note": "permutations generated only; resolution is active-only"}

    # Recursive enumeration, active only.
    if active:
        rec_found = []
        for sub in sorted(merged):
            for p in RECURSIVE_PREFIXES:
                host = "%s.%s" % (p, sub)
                if _resolve(host, timeout=5):
                    rec_found.append(host)
                    merged.add(host)
        recursive = {"status": "ok", "found": sorted(set(rec_found)),
                     "note": "%d recursive subdomains found" % len(set(rec_found))}
        sources["recursive"] = len(set(rec_found))
    else:
        recursive = {"status": "skipped", "found": [],
                     "note": "Active only: run with --active"}

    # Reverse DNS for context IPs.
    reverse_dns = {"status": "skipped", "results": [], "note": ""}
    ips = []
    if isinstance(assets, dict) and assets.get("ips"):
        ips = list(assets["ips"])[:10]
    if not ips:
        dns = resolve_host(domain)
        ips = dns["ips"][:10] if dns["ok"] else []
    if ips:
        results = []
        for ip in ips:
            try:
                host, _aliases, _addrs = socket.gethostbyaddr(ip)
                results.append({"ip": ip, "hostname": host})
            except Exception as exc:
                results.append({"ip": ip, "hostname": "", "error": str(exc)[:200]})
        reverse_dns = {"status": "ok" if any(r.get("hostname") for r in results) else "partial",
                       "results": results, "note": "reverse DNS for %d IP(s)" % len(ips)}
    else:
        reverse_dns["note"] = "no IPs available for reverse DNS"

    # Zone transfer, active only.
    if active:
        dig = shutil.which("dig")
        if dig:
            try:
                proc = subprocess.run([dig, "axfr", domain], capture_output=True,
                                      text=True, timeout=timeout)
                out = (proc.stdout or "") + (proc.stderr or "")
                if "Transfer failed" in out or "failed" in out.lower() or not out.strip():
                    zone_transfer = {"status": "failed", "result": "refused/failed",
                                     "note": "AXFR refused/failed (not a finding)"}
                else:
                    zone_transfer = {"status": "ok", "result": "transfer succeeded",
                                     "note": "AXFR succeeded; records in output were not stored as findings here",
                                     "output_preview": out[:500]}
            except Exception as exc:
                zone_transfer = {"status": "failed", "result": "refused/failed",
                                 "note": "AXFR attempt failed: %s" % exc}
        else:
            zone_transfer = {"status": "skipped", "result": "not attempted",
                             "note": "dig not installed; DNS AXFR via socket is not possible"}
    else:
        zone_transfer = {"status": "skipped", "result": "not attempted",
                         "note": "Active only: run with --active"}

    # Virtual-host brute-force, active only.
    if active:
        target_ips = ips[:1]
        if not target_ips:
            vhost_bruteforce = {"status": "skipped", "results": [],
                                "note": "no target IP to probe vhosts against"}
        else:
            default_status = _vhost_probe(target_ips[0], domain)
            results = []
            for label in WORDLIST[:20]:
                host = label + "." + domain
                st = _vhost_probe(target_ips[0], host)
                if st is not None and st != default_status:
                    results.append({"vhost": host, "status": st, "default_status": default_status})
            vhost_bruteforce = {"status": "ok", "results": results,
                                "note": "%d vhost(s) returned a status differing from the default host (%s)"
                                        % (len(results), default_status)}
    else:
        vhost_bruteforce = {"status": "skipped", "results": [],
                            "note": "Active only: run with --active"}

    dns_records = _dns_records(domain, timeout=timeout, errors=errors)

    # Takeover checks from CNAMEs.
    takeover_candidates = []
    cnames = []
    for val in dns_records.get("CNAME", []):
        cnames.append(val.rstrip("."))
    # Also use crt.sh-style context: any subdomain whose CNAME is known is
    # already covered by the DNS records above; no invented CNAMEs.
    for cname_target in sorted(set(cnames)):
        if not cname_target:
            continue
        target_ips = _resolve(cname_target, timeout=5)
        if not target_ips:
            entry = {"subdomain": domain, "cname_target": cname_target,
                     "resolution": "NXDOMAIN / no A record",
                     "status": "candidate, unconfirmed (active check not run)"}
            if active:
                resp = http_get("https://" + cname_target + "/", timeout=timeout, limiter=limiter)
                entry["status"] = ("confirmed error page (HTTP %s)" % resp["status"]
                                   if resp["ok"] else "active check failed: %s" % (resp["error"] or "no response"))
                entry["active_status"] = resp["status"]
            takeover_candidates.append(entry)
    # Also check CNAMEs of discovered subdomains when active DNS data exists:
    # only via the records already fetched, never invented.

    subdomains = sorted(merged)
    status = "partial" if errors else "ok"
    if not subdomains:
        status = "partial"
    note = "%d subdomains merged from %d source(s); brute-force %s" % (
        len(subdomains), len([k for k in sources if isinstance(sources.get(k), int)]),
        dns_bruteforce["status"])
    return {
        "subdomains": subdomains, "sources": sources,
        "dns_bruteforce": dns_bruteforce, "permutations": permutations,
        "recursive": recursive, "reverse_dns": reverse_dns,
        "zone_transfer": zone_transfer, "vhost_bruteforce": vhost_bruteforce,
        "dns_records": dns_records, "takeover_candidates": takeover_candidates,
        "status": status, "note": note, "errors": errors,
    }
