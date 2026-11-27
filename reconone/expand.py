"""Expanding the target (Section 13): related domains, other TLDs,
analytics IDs, favicon hash, acquisitions (manual note only).
Never queries a favicon-hash service or Google for related sites.
Never raises for network errors; never invents data."""
import hashlib
import re

from .utils import http_get, redact, esc, extract_title, resolve_host

OTHER_TLDS = [".net", ".org", ".io", ".co", ".app", ".dev", ".ai", ".uk",
              ".com.au", ".de", ".fr", ".in"]
SUBSIDIARY_KEYWORDS = ["subsidiary", "subsidiaries", "acquired", "acquisition",
                       "parent company", "owned by", "part of the", "our brands",
                       "portfolio company"]


def _ctx(context):
    return context if isinstance(context, dict) else {}


def run_expand(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = _ctx(context)
    errors = []
    homepage_text = ctx.get("homepage_text") or ""
    assets = ctx.get("assets") or {}
    tls = {}
    if isinstance(assets, dict):
        tls = assets.get("tls") or {}

    # Related domains from cert SANs / org fields already in context.
    related = set()
    sans = []
    if isinstance(tls, dict):
        sans = tls.get("sans") or []
        org = (tls.get("subject") or "") + " " + (tls.get("issuer") or "")
    else:
        org = ""
    for name in sans:
        name = str(name).strip().lower().lstrip("*.")
        if name and name != domain and "." in name:
            related.add(name)
    # RDAP org name, if the caller put it in context (passive whois result).
    whois_org = ""
    if isinstance(ctx.get("whois"), dict):
        whois_org = ctx["whois"].get("registrant_org") or ctx["whois"].get("registrar") or ""
    related_domains = {"status": "ok" if related else "partial",
                       "domains": sorted(related),
                       "sources": {"cert_sans": len(sans),
                                   "rdap_org": whois_org[:200] if whois_org else ""},
                       "note": ("%d related domain(s) from cert SANs in context"
                                % len(related) if related else
                                "no related domains found in cert SANs/org fields in context")}

    # Other TLDs: same brand, resolve only.
    brand = domain.split(".")[0] if "." in domain else domain
    other_tlds = {"status": "ok", "results": [], "note": ""}
    for tld in OTHER_TLDS[:12]:
        host = brand + tld
        probe = resolve_host(host)
        other_tlds["results"].append({"host": host,
                                      "live": bool(probe["ok"] and probe["ips"]),
                                      "ips": probe["ips"] if probe["ok"] else []})
    live = sum(1 for r in other_tlds["results"] if r["live"])
    other_tlds["note"] = "%d of %d other-TLD variants resolve" % (live, len(other_tlds["results"]))

    # Analytics IDs found in homepage text only; never queried.
    analytics_ids = {"status": "ok", "ids": [], "note": ""}
    found = set()
    for pat in (r"UA-\d{4,10}-\d+", r"G-[A-Z0-9]{6,12}", r"pub-\d{10,20}",
                r"GTM-[A-Z0-9]{5,10}", r"AW-[0-9]{6,12}"):
        found.update(re.findall(pat, homepage_text or ""))
    analytics_ids["ids"] = sorted(found)
    analytics_ids["note"] = ("%d analytics ID(s) found in homepage text; "
                             "not queried against any related-sites service"
                             % len(found))

    # Favicon hash: compute md5 of /favicon.ico if fetched; never query a service.
    favicon_hash = {"status": "skipped", "md5": "", "url": "", "note": ""}
    fav_url = "https://" + domain + "/favicon.ico"
    resp = http_get(fav_url, timeout=timeout, limiter=limiter)
    if resp["ok"] and resp["status"] == 200 and resp.get("content"):
        digest = hashlib.md5(resp["content"]).hexdigest()
        favicon_hash = {"status": "ok", "md5": digest, "url": fav_url,
                        "note": "md5 of fetched /favicon.ico; no favicon-hash service queried"}
    elif resp["ok"]:
        favicon_hash["note"] = "favicon.ico returned HTTP %s" % resp["status"]
        favicon_hash["url"] = fav_url
    else:
        favicon_hash["note"] = "favicon.ico not fetched: %s" % (resp["error"] or "no response")
        favicon_hash["url"] = fav_url
        errors.append("favicon fetch failed: %s" % (resp["error"] or ("HTTP %s" % resp["status"])))

    # Acquisitions / subsidiaries: manual note only.
    subsidiary_hits = []
    low = (homepage_text or "").lower()
    for kw in SUBSIDIARY_KEYWORDS:
        if kw in low:
            subsidiary_hits.append(kw)
    acquisitions = {"status": "manual",
                    "note": "Check company filings / press releases manually; no automated source was queried.",
                    "subsidiary_keywords_in_homepage": sorted(set(subsidiary_hits))}

    status = "partial" if errors else "ok"
    note = "related %d, other-TLD live %d/%d, analytics IDs %d" % (
        len(related), live, len(other_tlds["results"]), len(found))
    return {
        "related_domains": related_domains, "other_tlds": other_tlds,
        "analytics_ids": analytics_ids, "favicon_hash": favicon_hash,
        "acquisitions": acquisitions,
        "status": status, "note": note, "errors": errors,
    }
