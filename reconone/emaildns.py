"""Email and DNS posture (Section 12): SPF, DKIM, DMARC, MX, mail subdomains.
Uses dnspython if importable, else dig/nslookup CLI, else socket for A/AAAA.
Never raises for network errors; never claims a key is valid without fetching it."""
import re
import shutil
import socket
import subprocess

from .utils import http_get, redact, esc, extract_title, resolve_host

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail"]
MAIL_LABELS = ["mail", "webmail", "autodiscover", "smtp", "imap", "pop", "mx",
               "exchange", "owa"]


def _has_dnspython():
    try:
        import dns.resolver  # type: ignore
        return True
    except Exception:
        return False


def _dns_query(name, rtype, timeout=5):
    """List of string answers; [] means none found or not queryable."""
    try:
        import dns.resolver  # type: ignore
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        answers = resolver.resolve(name, rtype)
        return [str(a).strip().strip('"') for a in answers]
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
        try:
            socket.setdefaulttimeout(timeout)
            info = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
            return sorted({item[4][0] for item in info})
        except Exception:
            return []
    return []


def _txt_records(name, timeout=5):
    return _dns_query(name, "TXT", timeout=timeout)


def _parse_spf(txt_records):
    spf = {"status": "missing", "record": "", "includes": [], "mechanisms": [],
           "all_mechanism": "", "note": "no SPF record found"}
    for rec in txt_records:
        if rec.strip().lower().startswith("v=spf1"):
            spf["record"] = rec.strip()
            spf["includes"] = re.findall(r"include:([^\s]+)", rec)
            spf["mechanisms"] = [t for t in rec.split() if t and not t.startswith("v=spf1")]
            if "-all" in rec:
                spf["all_mechanism"] = "-all"
                spf["status"] = "ok"
                spf["note"] = "SPF present with hard fail (-all)"
            elif "~all" in rec:
                spf["all_mechanism"] = "~all"
                spf["status"] = "weak"
                spf["note"] = "SPF present with soft fail (~all); consider -all"
            elif "+all" in rec:
                spf["all_mechanism"] = "+all"
                spf["status"] = "weak"
                spf["note"] = "SPF present with +all (permits all senders)"
            else:
                spf["all_mechanism"] = "none"
                spf["status"] = "weak"
                spf["note"] = "SPF present but no all mechanism"
            break
    return spf


def _parse_dmarc(txt_records):
    dmarc = {"status": "missing", "record": "", "policy": "", "rua": "", "pct": "",
             "note": "no DMARC record found"}
    for rec in txt_records:
        if rec.strip().lower().startswith("v=dmarc1"):
            dmarc["record"] = rec.strip()
            m = re.search(r"p=([a-z]+)", rec, re.I)
            dmarc["policy"] = m.group(1).lower() if m else ""
            m = re.search(r"rua=([^;\s]+)", rec, re.I)
            dmarc["rua"] = m.group(1) if m else ""
            m = re.search(r"pct=(\d+)", rec, re.I)
            dmarc["pct"] = m.group(1) if m else ""
            policy = dmarc["policy"]
            if policy == "reject":
                dmarc["status"] = "ok"
                dmarc["note"] = "DMARC p=reject"
            elif policy == "quarantine":
                dmarc["status"] = "ok"
                dmarc["note"] = "DMARC p=quarantine"
            elif policy == "none":
                dmarc["status"] = "weak"
                dmarc["note"] = "DMARC p=none (monitoring only)"
            else:
                dmarc["status"] = "weak"
                dmarc["note"] = "DMARC present but policy unclear"
            break
    return dmarc


def _mail_provider(mx_host):
    host = (mx_host or "").lower()
    if "google" in host or "googlemail" in host:
        return "google"
    if "outlook" in host or "microsoft" in host or "office365" in host:
        return "microsoft"
    if "proton" in host:
        return "proton"
    if "zoho" in host:
        return "zoho"
    if "yahoo" in host:
        return "yahoo"
    if "icloud" in host or "apple" in host:
        return "apple"
    if "amazonaws" in host or "ses" in host:
        return "amazon ses"
    return "unknown"


def run_emaildns(domain, timeout=15, limiter=None, active=False, context=None):
    errors = []
    method = "dnspython" if _has_dnspython() else ("dig" if shutil.which("dig") else
            ("nslookup" if shutil.which("nslookup") else "socket (A/AAAA only)"))
    if method.startswith("socket"):
        errors.append("DNS TXT/MX queries not available: no dnspython, dig, or nslookup; only A/AAAA via socket")

    txt_records = _txt_records(domain)
    spf = _parse_spf(txt_records)
    spf["method"] = method
    dmarc = _parse_dmarc(_txt_records("_dmarc." + domain))
    dmarc["method"] = method

    dkim = {"status": "skipped", "selectors": {}, "method": method, "note": ""}
    if method.startswith("socket"):
        dkim["status"] = "skipped"
        dkim["note"] = "DKIM TXT queries need dnspython/dig/nslookup; none available"
        for sel in DKIM_SELECTORS:
            dkim["selectors"][sel] = {"found": False, "record": "",
                                      "note": "not queried (no DNS TXT method)"}
    else:
        found_any = False
        for sel in DKIM_SELECTORS:
            recs = _txt_records("%s._domainkey.%s" % (sel, domain))
            dkim_recs = [r for r in recs if "v=DKIM1" in r or "p=" in r]
            found = bool(dkim_recs)
            found_any = found_any or found
            dkim["selectors"][sel] = {"found": found,
                                      "record": dkim_recs[0][:500] if dkim_recs else "",
                                      "note": ("DKIM TXT record found; key validity not assessed "
                                               "without fetching/parsing the key" if found
                                               else "no DKIM TXT record for this selector")}
        dkim["status"] = "ok" if found_any else "missing"
        dkim["note"] = ("DKIM record found for at least one selector" if found_any
                        else "no DKIM record found for common selectors")

    mx_raw = _dns_query(domain, "MX", timeout=5)
    mx_records = []
    for val in mx_raw:
        # dig +short returns "10 mail.example.com."; nslookup returns raw lines.
        m = re.match(r"(\d+)\s+(\S+)", val.strip())
        if m:
            mx_records.append({"preference": int(m.group(1)), "host": m.group(2).rstrip("."),
                               "provider": _mail_provider(m.group(2))})
        elif "mail exchanger" in val.lower():
            m2 = re.search(r"=\s*(\S+)", val)
            if m2:
                mx_records.append({"preference": 0, "host": m2.group(1).rstrip("."),
                                   "provider": _mail_provider(m2.group(1))})
    mx = {"status": "ok" if mx_records else "missing", "records": mx_records,
          "providers": sorted({r["provider"] for r in mx_records}),
          "method": method,
          "note": ("%d MX record(s)" % len(mx_records) if mx_records else "no MX records found")}

    mail_subdomains = {"status": "ok", "results": [], "method": "socket resolve", "note": ""}
    for label in MAIL_LABELS:
        host = label + "." + domain
        probe = resolve_host(host)
        mail_subdomains["results"].append({"host": host, "live": bool(probe["ok"] and probe["ips"]),
                                           "ips": probe["ips"] if probe["ok"] else []})
    live = sum(1 for r in mail_subdomains["results"] if r["live"])
    mail_subdomains["note"] = "%d of %d mail subdomains resolve" % (live, len(MAIL_LABELS))

    status = "ok"
    if errors or spf["status"] == "missing" or dmarc["status"] == "missing":
        status = "partial"
    note = "SPF %s, DKIM %s, DMARC %s, MX %d record(s)" % (
        spf["status"], dkim["status"], dmarc["status"], len(mx_records))
    return {
        "spf": spf, "dkim": dkim, "dmarc": dmarc, "mx": mx,
        "mail_subdomains": mail_subdomains,
        "status": status, "note": note, "errors": errors,
    }
