"""Duplicate checker. Honest by design: never invents a duplicate report."""
import re

from .utils import http_get

KNOWN_PATTERNS = [
    {"pattern": "token survives password rotation", "class": "CWE-613",
     "note": "Check token lifecycle: old tokens must stop working after rotation."},
    {"pattern": "token survives account deactivation", "class": "CWE-613",
     "note": "Check token lifecycle: old tokens must stop working after deactivation."},
    {"pattern": "IDOR / owner binding failure", "class": "CWE-639",
     "note": "Check object IDs in URLs: one user must not read another user's object."},
    {"pattern": "secret in client-side JavaScript", "class": "CWE-798",
     "note": "Check JS bundles for hard-coded keys or tokens."},
    {"pattern": "exposed OpenAPI / Swagger docs", "class": "CWE-200",
     "note": "Check whether API docs expose internal endpoints or admin operations."},
    {"pattern": "GraphQL introspection enabled", "class": "CWE-200",
     "note": "Check whether introspection exposes schema and admin fields."},
    {"pattern": "CSRF on state-changing endpoint", "class": "CWE-352",
     "note": "Check whether state changes lack a CSRF token."},
]


def run_duplicates(domain, leads, timeout=15, limiter=None):
    """Attempt no-key public searches, record success or failure honestly."""
    result = {"known_patterns": KNOWN_PATTERNS, "matched_patterns": [],
              "public_searches": [], "status": "ok", "errors": []}
    lead_text = " ".join((lead.get("title", "") + " " + lead.get("reason", "")) for lead in leads).lower()
    for item in KNOWN_PATTERNS:
        key = item["pattern"].split("/")[0].strip().lower()
        if any(word in lead_text for word in key.split()[:3]):
            result["matched_patterns"].append(item["pattern"])
    # DuckDuckGo HTML search, no key. Often rate-limited, so failure is recorded, not hidden.
    query = "site:hackerone.com " + domain
    url = "https://html.duckduckgo.com/html/?q=" + query.replace(" ", "+")
    fetched = http_get(url, timeout=timeout, limiter=limiter)
    if fetched["ok"] and fetched["status"] == 200:
        count = len(re.findall(r"result__a", fetched["text"] or ""))
        result["public_searches"].append({
            "source": "DuckDuckGo HTML search", "query": query,
            "status": "checked", "result_count_estimate": count,
            "note": "Count is an estimate from the HTML page, not a HackerOne API result."})
    else:
        result["public_searches"].append({
            "source": "DuckDuckGo HTML search", "query": query,
            "status": "failed", "result_count_estimate": 0,
            "note": "Search failed: %s. Duplicate status for this source is unknown, not clean." % (fetched["error"] or ("HTTP %s" % fetched["status"]))})
        result["errors"].append("public search failed, duplicate status unknown for that source")
        result["status"] = "partial"
    result["disclaimer"] = (
        "No duplicate was confirmed by this tool. A lead is only a duplicate when a real "
        "disclosed report or advisory matches it. Check HackerOne hacktivity and the program "
        "page by hand before submitting any finding.")
    return result
