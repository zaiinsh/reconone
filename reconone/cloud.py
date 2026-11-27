"""Cloud and third-party assets: bucket candidates, cloud ranges note,
third-party services, CORS, exposed storage links.

Bucket checks are HEAD requests only, capped at 8 candidate names, and only
for names derived from the target brand. No listing, no download, and a
bucket is never claimed open without a 200 plus a readable listing, which
this module never attempts.
"""
import re
import urllib.request
from urllib.parse import urlparse

from .utils import http_get, redact, esc, extract_title, resolve_host, same_host, normalise_url

BUCKET_SUFFIXES = ["", "-assets", "-static", "-backup", "-media", "-uploads",
                   "-files", "-data"]
THIRD_PARTY = {
    "Okta": ["okta.com", "okta"],
    "Zendesk": ["zendesk.com", "zendesk"],
    "Atlassian": ["atlassian.net", "atlassian.com", "jira", "confluence"],
    "Intercom": ["intercom.io", "intercom"],
    "Stripe": ["stripe.com", "stripe"],
    "Segment": ["segment.com", "segment.io"],
    "Google Analytics": ["google-analytics.com", "googletagmanager.com", "gtag"],
    "Cloudflare": ["cloudflare.com", "cloudflareinsights.com"],
    "AWS CloudFront": ["cloudfront.net"],
    "Sentry": ["sentry.io"],
    "HubSpot": ["hubspot.com", "hs-scripts.com"],
    "Salesforce": ["salesforce.com", "force.com"],
    "Statuspage": ["statuspage.io", "status.io"],
}
STORAGE_RE = re.compile(r"https?://[A-Za-z0-9_.-]*(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|cloudfront\.net)[^\s\"'<>]*", re.I)
IP_RANGE_URLS = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "azure": "https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63/ServiceTags_Public_20250101.json",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
}


def _head(url, timeout=15):
    """Single HEAD request via stdlib urllib. Never raises."""
    try:
        req = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "ReconOne/1.0 (passive recon; read-only)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"ok": True, "status": resp.status, "error": None}
    except urllib.error.HTTPError as exc:
        return {"ok": True, "status": exc.code, "error": None}
    except Exception as exc:
        return {"ok": False, "status": None,
                "error": "%s: %s" % (type(exc).__name__, str(exc)[:200])}


def _bucket_candidates(domain):
    label = domain.split(".")[0]
    names = []
    for suffix in BUCKET_SUFFIXES:
        for base in (domain, label):
            name = base + suffix
            if name not in names:
                names.append(name)
        if len(names) >= 8:
            break
    return names[:8]


def run_cloud(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context if isinstance(context, dict) else {}
    errors = []
    homepage_text = ctx.get("homepage_text") or ""
    homepage_url = ctx.get("homepage_url") or ("https://" + domain + "/")
    assets = ctx.get("assets") if isinstance(ctx.get("assets"), dict) else {}
    js_text = ctx.get("js_text") if isinstance(ctx.get("js_text"), str) else ""

    # Buckets: HEAD only, max 8 candidates, all derived from the brand name.
    bucket_candidates = []
    for name in _bucket_candidates(domain):
        for provider, host in (("aws-s3", "%s.s3.amazonaws.com" % name),
                               ("gcp-storage", "%s.storage.googleapis.com" % name),
                               ("azure-blob", "%s.blob.core.windows.net" % name)):
            url = "https://" + host + "/"
            if limiter:
                limiter.wait()
            result = _head(url, timeout=timeout)
            entry = {"name": name, "provider": provider, "url": url,
                     "status": result["status"],
                     "evidence": ("HEAD returned HTTP %s" % result["status"]
                                  if result["status"] is not None
                                  else "HEAD failed: %s" % result["error"]),
                     "open": False,
                     "note": "HEAD only; not claimed open (a 200 alone is not a readable listing)"}
            if not result["ok"]:
                errors.append("bucket HEAD failed %s: %s" % (url, result["error"]))
            bucket_candidates.append(entry)

    cloud_ip_ranges = {
        "status": "manual",
        "note": ("Cloud IP ranges are not downloaded in a passive run; check the "
                 "public range files manually if the target is known to run on a cloud."),
        "urls": IP_RANGE_URLS,
    }

    # Third-party services: hostname / keyword evidence in page + JS text.
    combined = homepage_text + "\n" + js_text
    lowered = combined.lower()
    third_party_services = []
    for service, keywords in THIRD_PARTY.items():
        hits = [kw for kw in keywords if kw.lower() in lowered]
        if hits:
            third_party_services.append({"service": service, "evidence": hits})

    # CORS from homepage response headers in context.
    homepage = assets.get("homepage") if isinstance(assets.get("homepage"), dict) else {}
    headers = homepage.get("headers") if isinstance(homepage.get("headers"), dict) else {}
    if not headers and isinstance(ctx.get("headers"), dict):
        headers = ctx["headers"]
    cors = {"allow_origin": headers.get("Access-Control-Allow-Origin", ""),
            "allow_credentials": headers.get("Access-Control-Allow-Credentials", ""),
            "note": "No CORS headers observed in homepage response."}
    if cors["allow_origin"]:
        cors["note"] = "Access-Control-Allow-Origin observed: %s" % cors["allow_origin"]
        if (cors["allow_origin"] == "*"
                and str(cors["allow_credentials"]).lower() == "true"):
            cors["note"] += " WARNING: wildcard origin with credentials allowed."

    # Exposed storage links in page / JS text.
    storage_links = sorted(set(STORAGE_RE.findall(combined)))[:50]

    status = "partial" if errors else "ok"
    note = ("%d bucket HEAD checks, %d third-party services detected, "
            "%d storage links found" % (len(bucket_candidates),
                                        len(third_party_services),
                                        len(storage_links)))
    return {"bucket_candidates": bucket_candidates,
            "cloud_ip_ranges": cloud_ip_ranges,
            "third_party_services": third_party_services,
            "cors": cors, "storage_links": storage_links,
            "status": status, "note": note, "errors": errors}
