"""Report builders: interactive HTML, Markdown, and the shared data model."""
import json
from datetime import datetime, timezone

from . import __version__
from .utils import esc

CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;margin:0;color:#1a1a1a;background:#f4f4f2}
.cover{background:#0f2040;color:#fff;padding:56px 48px}
.cover h1{font-size:42px;margin:0 0 8px}.cover p{font-size:17px;opacity:.9;max-width:760px}
.badge{display:inline-block;background:#e8b400;color:#111;padding:4px 10px;border-radius:20px;font-weight:700;margin-right:8px}
.wrap{max-width:1020px;margin:0 auto;padding:24px}
.card{background:#fff;border:1px solid #ddd;border-radius:10px;padding:20px;margin:16px 0}
h2{border-bottom:2px solid #0f2040;padding-bottom:6px}h3{margin-top:18px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{border:1px solid #ddd;padding:7px;text-align:left;vertical-align:top}
th{background:#eef2f7}code{background:#eef2f7;padding:1px 5px;border-radius:4px;word-break:break-all}
input{width:100%;padding:10px;border:1px solid #bbb;border-radius:8px;font-size:15px}
.toc a{color:#0f2040}.muted{color:#555}.pill{display:inline-block;padding:2px 8px;border-radius:12px;background:#eef2f7;font-size:12px}
@media print{body{background:#fff}.cover{padding:24px}.card{border:1px solid #999;break-inside:avoid}input{display:none}}
"""


def build_summary(data):
    assets = data["assets"]
    jsapi = data["jsapi"]
    coverage = data["coverage"]
    return {
        "domain": data["domain"],
        "generated_utc": data["generated_utc"],
        "subdomain_count": len(assets.get("subdomains", [])),
        "ip_count": len(assets.get("ips", [])),
        "endpoint_count": len(jsapi.get("endpoints", {})),
        "param_count": len(jsapi.get("params", {})),
        "lead_count": len(data["leads"]),
        "top_lead": data["leads"][0]["title"] if data["leads"] else "No ranked lead found",
        "overall_coverage_percent": coverage.get("overall_coverage_percent", 0),
        "module_status": data["module_status"],
    }


def _rows(items, cols):
    out = []
    for item in items:
        out.append("<tr>" + "".join("<td>%s</td>" % esc(item.get(col, "")) for col in cols) + "</tr>")
    return "\n".join(out)


CHECKLIST_SECTIONS = [
    (2, "Passive recon", "passive"),
    (3, "Subdomain enumeration", "subdomains"),
    (4, "Live host discovery and port scanning", "livehosts"),
    (5, "Technology fingerprinting", "fingerprint"),
    (6, "Content and hidden page discovery", "content"),
    (7, "API discovery", "apidiscovery"),
    (8, "JavaScript analysis", "jsanalysis"),
    (9, "Parameter and input discovery", "params"),
    (10, "Authentication and application mapping", "authmap"),
    (11, "Cloud and third-party assets", "cloud"),
    (12, "Email and DNS posture", "emaildns"),
    (13, "Expanding the target", "expand"),
    (14, "Automation and monitoring", "monitor"),
]


def _fmt_checklist_value(value):
    if value is None:
        return "none"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value[:500] if len(value) > 500 else value
    if isinstance(value, dict):
        if not value:
            return "none"
        parts = []
        for key in sorted(value.keys())[:12]:
            parts.append("%s: %s" % (key, _fmt_checklist_value(value[key])[:200]))
        return "; ".join(parts)
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        if not items:
            return "none"
        shown = [_fmt_checklist_value(item)[:200] for item in items[:10]]
        extra = " (+%d more)" % (len(items) - 10) if len(items) > 10 else ""
        return ", ".join(shown) + extra
    return str(value)[:500]


def _checklist_section(number, title, section):
    if not isinstance(section, dict) or not section:
        return ("<div class='card' id='check-%s'><h2>%s. %s</h2>"
                "<p>Status: not run in this report.</p></div>") % (number, number, esc(title))
    rows = ""
    for key in sorted(section.keys()):
        if key in ("status", "note", "errors"):
            continue
        rows += "<tr><td><code>%s</code></td><td>%s</td></tr>" % (
            esc(key), esc(_fmt_checklist_value(section[key])))
    errors = section.get("errors") or []
    return ("<div class='card' id='check-%s'><h2>%s. %s</h2>"
            "<p><b>Status:</b> %s. %s</p>"
            "<p><b>Errors / skipped sources:</b> %s</p>"
            "<table><tr><th>Item</th><th>Finding</th></tr>%s</table></div>") % (
        number, number, esc(title), esc(section.get("status", "")),
        esc(section.get("note", "")), esc("; ".join(str(e) for e in errors[:10]) or "none"),
        rows or "<tr><td>none</td><td>No findings recorded</td></tr>")


def build_checklist_html(data):
    parts = []
    for number, title, key in CHECKLIST_SECTIONS:
        parts.append(_checklist_section(number, title, data.get(key) or {}))
    return "\n".join(parts)


def build_html(data):
    summary = build_summary(data)
    assets = data["assets"]
    jsapi = data["jsapi"]
    urls = data["urls"]
    business = data["business"]
    coverage = data["coverage"]
    scope = data["scope"]
    dup = data["duplicates"]
    leads_html = ""
    for lead in data["leads"]:
        leads_html += (
            "<div class='card lead'><h3>#%s %s <span class='pill'>%s / %s</span></h3>"
            "<p><b>Reason:</b> %s</p><p><b>Evidence:</b> %s</p>"
            "<p><b>Repro template:</b></p><pre>%s</pre></div>" % (
                lead["rank"], esc(lead["title"]), esc(lead["severity"]), lead["score"],
                esc(lead["reason"]), esc(lead["evidence"]), esc(lead["repro"])))
    if not leads_html:
        leads_html = "<p>No ranked lead was found from the passive surface. That is a result, not a failure. Live testing may still find issues.</p>"
    endpoint_rows = "".join(
        "<tr><td><code>%s</code></td><td>%s</td></tr>" % (esc(path), count)
        for path, count in sorted(jsapi.get("endpoints", {}).items()))
    cov_rows = "".join(
        "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(row["endpoint"]), esc(row["role"]), esc(row["status"]), esc(row["proof"]))
        for row in coverage.get("rows", [])[:200])
    status_rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(name), esc(info.get("status", "")), esc(info.get("note", "")))
        for name, info in summary["module_status"].items())
    ai = data.get("ai") or {}
    if ai.get("status") == "ok":
        ai_html = ("<p><b>Provider:</b> %s, <b>Model:</b> %s</p>"
                   "<p><b>Business logic:</b> %s</p><p><b>Owner binding:</b> %s</p>"
                   "<p><b>Duplicate notes:</b> %s</p>") % (
            esc(ai.get("provider", "")), esc(ai.get("model", "")),
            esc(ai.get("business_explanation", "") or "none given"),
            esc(ai.get("owner_binding_explanation", "") or "none given"),
            esc(ai.get("duplicate_notes", "") or "none given"))
        for lead in data["leads"]:
            if lead.get("ai_reason"):
                ai_html += "<p><b>%s:</b> AI score %s. %s</p>" % (
                    esc(lead["title"]), lead.get("score", ""), esc(lead["ai_reason"]))
    elif ai:
        ai_html = "<p>Status: %s. %s</p>" % (esc(ai.get("status", "skipped")), esc(ai.get("note", "")))
    else:
        ai_html = "<p>AI not requested for this run.</p>"
    browser = data.get("browser") or {}
    if browser.get("status") == "ok":
        browser_html = ("<p>%s</p><p><b>Engine:</b> %s</p>"
                        "<p><b>Network calls captured:</b> %s</p><p><b>Dynamic endpoints:</b> %s</p>") % (
            esc(browser.get("note", "")), esc(browser.get("engine", "")),
            esc(", ".join(browser.get("network_calls", [])) or "none"),
            esc(", ".join(sorted((browser.get("dynamic_endpoints", {}) or {}).keys())) or "none"))
    elif browser:
        browser_html = "<p>Status: %s. %s</p>" % (esc(browser.get("status", "skipped")), esc(browser.get("note", "")))
    else:
        browser_html = "<p>Browser rendering not requested for this run.</p>"
    diff = data.get("diff")
    if diff:
        diff_html = ("<p>Old run: %s. New run: %s.</p>"
                     "<p>New endpoints: %s. Removed endpoints: %s. New subdomains: %s. Removed subdomains: %s. "
                     "New leads: %s. Removed leads: %s. Changed leads: %s.</p>"
                     "<p><b>New endpoints:</b> %s</p><p><b>Removed endpoints:</b> %s</p>") % (
            esc(diff.get("old_generated", "")), esc(diff.get("new_generated", "")),
            diff["summary"]["new_endpoints"], diff["summary"]["removed_endpoints"],
            diff["summary"]["new_subdomains"], diff["summary"]["removed_subdomains"],
            diff["summary"]["new_leads"], diff["summary"]["removed_leads"], diff["summary"]["changed_leads"],
            esc(", ".join(diff["endpoints"]["new"]) or "none"),
            esc(", ".join(diff["endpoints"]["removed"]) or "none"))
    else:
        diff_html = "<p>No diff was requested for this run. Use reconone --diff OLD NEW to compare two runs.</p>"
    html_doc = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>ReconOne report - %s</title><style>%s</style></head><body>
<div class="cover"><span class="badge">ReconOne %s</span><span class="badge">Passive recon - first step</span>
<h1>ReconOne report</h1><p>Target: <b>%s</b><br>Generated: %s UTC<br>%s endpoints, %s subdomains, %s ranked leads, overall coverage %s%%</p></div>
<div class="wrap">
<div class="card toc"><h2>Contents</h2><p>
<a href="#summary">Executive summary</a> | <a href="#scope">Scope</a> | <a href="#assets">Asset inventory</a> |
<a href="#api">API map</a> | <a href="#business">Business logic</a> | <a href="#check-2">Checklist 2-14</a> | <a href="#leads">Ranked leads</a> |
<a href="#ai">AI review</a> | <a href="#browser">Browser rendering</a> | <a href="#diff">Diff</a> |
<a href="#coverage">Coverage proof</a> | <a href="#status">Module status</a></p>
<label>Filter this report: <input id="q" type="search" placeholder="Type to filter tables and leads" oninput="filterReport()"></label></div>
<div class="card" id="summary"><h2>Executive summary</h2>
<p>This is a passive, read-only first step. No login was used, no API key was required, and no attack was run. The tool mapped what is publicly visible, ranked what looks most worth testing live, and recorded what is still unchecked.</p>
<p><b>Top lead:</b> %s</p>
<p><b>Coverage:</b> %s%% overall. %s</p>
<p class="muted">%s</p></div>
<div class="card" id="scope"><h2>Scope</h2><p><b>Source:</b> %s (%s)</p>
<p><b>Safe harbor:</b> %s</p><p><b>In scope:</b></p><ul>%s</ul><p><b>Out of scope:</b></p><ul>%s</ul></div>
<div class="card" id="assets"><h2>Asset inventory</h2>
<p><b>IPs:</b> %s</p><p><b>DNS error:</b> %s</p>
<p><b>TLS:</b> %s</p><p><b>Homepage:</b> %s (HTTP %s) - %s</p>
<p><b>Tech stack:</b> %s</p>
<h3>Subdomains (%s) - source: %s</h3><p>%s</p>
<h3>Robots.txt</h3><pre>%s</pre><h3>Sitemap URLs (%s)</h3><p>%s</p></div>
<div class="card" id="api"><h2>API map</h2><h3>Endpoints (%s)</h3>
<table><tr><th>Endpoint</th><th>Hits</th></tr>%s</table>
<h3>Parameters</h3><p>%s</p>
<h3>Secret-like patterns (%s)</h3><p>%s</p>
<h3>OpenAPI docs</h3><p>%s</p><h3>GraphQL candidates</h3><p>%s</p></div>
<div class="card" id="business"><h2>Business logic</h2>
<p><b>Roles:</b> %s</p><p><b>Data objects:</b> %s</p><p><b>Lifecycle:</b> %s</p>
<p><b>Owner-binding candidates:</b> %s</p><p><b>Endpoint groups:</b> %s</p>
<p class="muted">%s</p></div>
<div class="card" id="leads"><h2>Ranked leads</h2>%s</div>
<div class="card" id="ai"><h2>AI review (optional)</h2>%s</div>
<div class="card" id="browser"><h2>Browser rendering (optional)</h2>%s</div>
<div class="card" id="diff"><h2>Diff vs an older run (optional)</h2>%s</div>
<div class="card" id="coverage"><h2>Coverage proof</h2>
<p><b>Overall:</b> %s%% - %s</p>
<p><b>Endpoints:</b> %s, <b>Params:</b> %s, <b>Roles:</b> %s, <b>Matrix rows:</b> %s</p>
<table><tr><th>Endpoint</th><th>Role</th><th>Status</th><th>Proof</th></tr>%s</table>
<p class="muted">Showing up to 200 rows. The full matrix is in the JSON output.</p></div>
<div class="card" id="status"><h2>Module status</h2>
<table><tr><th>Module</th><th>Status</th><th>Note</th></tr>%s</table>
<h3>Duplicate check</h3><p>%s</p><p><b>Matched known patterns:</b> %s</p><p><b>Public searches:</b> %s</p>
<h3>URLs discovered</h3><p>Crawled: %s pages. Archive URLs: %s. Sitemap URLs: %s.</p></div>
</div><script>
function filterReport(){var q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('.lead, tr').forEach(function(el){if(!el.textContent.toLowerCase().includes(q)){el.style.display='none';}else{el.style.display='';}});}
</script></body></html>""" % (
        esc(data["domain"]), CSS, __version__, esc(data["domain"]), esc(data["generated_utc"]),
        summary["endpoint_count"], summary["subdomain_count"], summary["lead_count"],
        summary["overall_coverage_percent"],
        esc(summary["top_lead"]), summary["overall_coverage_percent"], esc(coverage.get("formula", "")),
        esc(dup.get("disclaimer", "")),
        esc(scope.get("source", "")), esc(scope.get("status", "")), esc(scope.get("safe_harbor_text", "")),
        "".join("<li>%s</li>" % esc(x) for x in scope.get("in_scope", [])) or "<li>None listed</li>",
        "".join("<li>%s</li>" % esc(x) for x in scope.get("out_of_scope", [])) or "<li>None listed</li>",
        esc(", ".join(assets.get("ips", [])) or "none resolved"),
        esc(assets.get("dns_error") or "none"),
        esc(str(assets.get("tls", {}))),
        esc(assets.get("homepage", {}).get("url", "")),
        esc(str(assets.get("homepage", {}).get("status", ""))),
        esc(assets.get("homepage", {}).get("title", "")),
        esc(", ".join(assets.get("tech_stack", []))),
        len(assets.get("subdomains", [])), esc(assets.get("subdomain_source", "")),
        esc(", ".join(assets.get("subdomains", [])) or "none found"),
        esc(assets.get("robots", "") or "none found"),
        len(assets.get("sitemap_urls", [])), esc(", ".join(assets.get("sitemap_urls", [])) or "none found"),
        len(jsapi.get("endpoints", {})), endpoint_rows or "<tr><td>none</td><td>0</td></tr>",
        esc(", ".join(jsapi.get("params", {}).keys()) or "none found"),
        len(jsapi.get("secret_hits", [])),
        esc(str(jsapi.get("secret_hits", [])) or "none found"),
        esc(str(jsapi.get("openapi", [])) or "none found"),
        esc(str(jsapi.get("graphql", [])) or "none found"),
        esc(", ".join(business.get("roles", [])) or "none inferred"),
        esc(", ".join(business.get("data_objects", [])) or "none inferred"),
        esc(", ".join(business.get("lifecycle_states", [])) or "none inferred"),
        esc(", ".join(business.get("owner_binding_candidates", [])) or "none found"),
        esc(str(business.get("endpoint_groups", {}))),
        esc(" ".join(business.get("notes", []))),
        leads_html, ai_html, browser_html, diff_html,
        coverage.get("overall_coverage_percent", 0), esc(coverage.get("formula", "")),
        coverage.get("endpoint_count", 0), coverage.get("param_count", 0),
        coverage.get("role_count", 0), coverage.get("row_count", 0), cov_rows,
        status_rows,
        esc(dup.get("disclaimer", "")),
        esc(", ".join(dup.get("matched_patterns", [])) or "none matched"),
        esc(str(dup.get("public_searches", []))),
        len(urls.get("crawled", [])), len(urls.get("archive_urls", [])),
        len(urls.get("sitemap_urls", [])),
    )
    checklist_html = build_checklist_html(data)
    active_note = "Active checks were ON for this run (--active)." if data.get("active_flag") else "Passive only (default). Active checks were off for this run."
    checklist_html = ("<div class='card'><h2>Full checklist 2-14</h2><p>%s</p>"
                      "<p class='muted'>Each section records ok / partial / skipped / failed with a reason. "
                      "A skipped source is a fact, not a finding, and no data is ever invented.</p></div>\n" % esc(active_note)) + checklist_html
    html_doc = html_doc.replace('<div class="card" id="leads">', checklist_html + '\n<div class="card" id="leads">', 1)
    return html_doc


def build_markdown(data):
    summary = build_summary(data)
    lines = []
    lines.append("# ReconOne report - %s" % data["domain"])
    lines.append("")
    lines.append("Generated: %s UTC. Passive recon, first step. No login, no API key, no attack." % data["generated_utc"])
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append("- Endpoints: %s" % summary["endpoint_count"])
    lines.append("- Subdomains: %s" % summary["subdomain_count"])
    lines.append("- Ranked leads: %s" % summary["lead_count"])
    lines.append("- Overall coverage: %s%%" % summary["overall_coverage_percent"])
    lines.append("- Top lead: %s" % summary["top_lead"])
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    lines.append("Source: %s (%s). Safe harbor: %s" % (
        data["scope"].get("source", ""), data["scope"].get("status", ""), data["scope"].get("safe_harbor_text", "")))
    lines.append("")
    lines.append("## Ranked leads")
    lines.append("")
    for lead in data["leads"]:
        lines.append("### #%s %s (%s, %s)" % (lead["rank"], lead["title"], lead["severity"], lead["score"]))
        lines.append("")
        lines.append("Reason: %s" % lead["reason"])
        lines.append("")
        lines.append("Evidence: %s" % lead["evidence"])
        lines.append("")
    ai = data.get("ai") or {}
    if ai:
        lines.append("## AI review (optional)")
        lines.append("")
        lines.append("Status: %s. %s" % (ai.get("status", "skipped"), ai.get("note", "")))
        if ai.get("business_explanation"):
            lines.append("")
            lines.append("Business logic: %s" % ai["business_explanation"])
        if ai.get("owner_binding_explanation"):
            lines.append("")
            lines.append("Owner binding: %s" % ai["owner_binding_explanation"])
        lines.append("")
    browser = data.get("browser") or {}
    if browser:
        lines.append("## Browser rendering (optional)")
        lines.append("")
        lines.append("Status: %s. %s" % (browser.get("status", "skipped"), browser.get("note", "")))
        lines.append("")
    diff = data.get("diff")
    if diff:
        lines.append("## Diff vs an older run")
        lines.append("")
        lines.append("New endpoints: %s. Removed endpoints: %s. New subdomains: %s. Removed subdomains: %s." % (
            diff["summary"]["new_endpoints"], diff["summary"]["removed_endpoints"],
            diff["summary"]["new_subdomains"], diff["summary"]["removed_subdomains"]))
        lines.append("New leads: %s. Removed leads: %s. Changed leads: %s." % (
            diff["summary"]["new_leads"], diff["summary"]["removed_leads"], diff["summary"]["changed_leads"]))
        lines.append("")
    lines.append("## Full checklist 2-14")
    lines.append("")
    lines.append("Active checks: %s" % ("on (--active)" if data.get("active_flag") else "off (passive only, default)"))
    lines.append("")
    for number, title, key in CHECKLIST_SECTIONS:
        section = data.get(key) or {}
        lines.append("### %s. %s" % (number, title))
        lines.append("")
        lines.append("Status: %s. %s" % (section.get("status", "not run"), section.get("note", "")))
        lines.append("")
        for item_key in sorted(section.keys()):
            if item_key in ("status", "note", "errors"):
                continue
            lines.append("- %s: %s" % (item_key, _fmt_checklist_value(section[item_key])[:300]))
        if section.get("errors"):
            lines.append("- errors: %s" % "; ".join(str(e) for e in section["errors"][:5]))
        lines.append("")
    lines.append("## Coverage proof")
    lines.append("")
    lines.append(data["coverage"].get("formula", ""))
    lines.append("")
    lines.append("Overall coverage: %s%%. Matrix rows: %s. Unchecked rows: %s." % (
        data["coverage"].get("overall_coverage_percent", 0),
        data["coverage"].get("row_count", 0), data["coverage"].get("unchecked_rows", 0)))
    lines.append("")
    lines.append("## Module status")
    lines.append("")
    for name, info in summary["module_status"].items():
        lines.append("- %s: %s - %s" % (name, info.get("status", ""), info.get("note", "")))
    return "\n".join(lines) + "\n"


def write_outputs(data, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    data["generated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    (output_dir / "report.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    (output_dir / "report.html").write_text(build_html(data), encoding="utf-8")
    (output_dir / "report.md").write_text(build_markdown(data), encoding="utf-8")
    return output_dir
