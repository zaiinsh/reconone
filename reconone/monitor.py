"""Automation and monitoring: pipeline chain, run history, diff alerts.

This module writes no files itself. It returns the run-history entry and
alerts for the CLI/report layer to persist. No network access.
"""
import datetime

from .utils import http_get, redact, esc, extract_title, resolve_host, same_host, normalise_url

DEFAULT_PIPELINE = ["scope", "assets", "jsapi", "urls", "business", "ranking",
                    "duplicates", "coverage", "jsanalysis", "params", "authmap",
                    "cloud", "monitor"]
ALERT_RULES = ["new subdomain", "new port", "new endpoint", "changed page"]


def _count(value):
    if isinstance(value, dict):
        return len(value)
    if isinstance(value, (list, tuple, set)):
        return len(value)
    return 0


def run_monitor(domain, timeout=15, limiter=None, active=False, context=None):
    ctx = context if isinstance(context, dict) else {}
    errors = []

    # Pipeline chain: statuses actually recorded in this invocation, else default.
    module_status = ctx.get("module_status") if isinstance(ctx.get("module_status"), dict) else {}
    if module_status:
        pipeline = [{"step": step, "status": module_status.get(step, "not run")}
                    for step in module_status]
    else:
        pipeline = [{"step": step, "status": "not run"} for step in DEFAULT_PIPELINE]

    # Run history entry (returned for the CLI/report to persist; no file I/O here).
    generated = ctx.get("generated_utc") or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    jsapi = ctx.get("jsapi") if isinstance(ctx.get("jsapi"), dict) else {}
    assets = ctx.get("assets") if isinstance(ctx.get("assets"), dict) else {}
    coverage = ctx.get("coverage") if isinstance(ctx.get("coverage"), dict) else {}
    run_history = {"domain": domain, "generated_utc": generated,
                   "endpoints": _count(jsapi.get("endpoints")),
                   "subdomains": _count(assets.get("subdomains")),
                   "leads": _count(ctx.get("leads")),
                   "coverage": coverage.get("overall_coverage_percent", 0.0)}
    output_folder = ctx.get("output_folder", "")
    report_path = ctx.get("report_path", "")

    # Diff / alerts from a previous run, if context carries one.
    diff = ctx.get("diff") if isinstance(ctx.get("diff"), dict) else {}
    alerts = []
    if diff:
        for item in (diff.get("subdomains", {}) or {}).get("new", []) or []:
            alerts.append({"type": "new subdomain", "item": item, "severity": "medium"})
        for item in (diff.get("endpoints", {}) or {}).get("new", []) or []:
            alerts.append({"type": "new endpoint", "item": item, "severity": "low"})
        for item in (diff.get("ips", {}) or {}).get("new", []) or []:
            alerts.append({"type": "new ip", "item": item, "severity": "medium"})
        for lead in (diff.get("leads", {}) or {}).get("changed", []) or []:
            title = lead.get("title", "") if isinstance(lead, dict) else str(lead)
            alerts.append({"type": "changed page", "item": title, "severity": "low"})
        for lead in (diff.get("leads", {}) or {}).get("new", []) or []:
            alerts.append({"type": "new lead", "item": lead, "severity": "low"})
        # New ports: from livehosts in context, if present.
        livehosts = ctx.get("livehosts")
        if isinstance(livehosts, list):
            for host in livehosts:
                if not isinstance(host, dict):
                    continue
                for port in host.get("open_ports") or host.get("ports") or []:
                    alerts.append({"type": "new port",
                                   "item": "%s:%s" % (host.get("host", host.get("ip", "")), port),
                                   "severity": "medium"})
        note = "%d alerts derived from diff against previous run" % len(alerts)
    else:
        note = "No previous run to compare; run again with --diff-against to get alerts."

    frameworks = {"status": "manual",
                  "note": ("ReconOne chains its own modules in one pipeline; external "
                           "frameworks (ReconFTW, Osmedeus, Axiom) are optional wrappers, "
                           "not required.")}
    status = "partial" if errors else "ok"
    return {"pipeline": pipeline, "run_history": run_history,
            "output_folder": output_folder, "report_path": report_path,
            "alerts": alerts, "alert_rules": list(ALERT_RULES),
            "frameworks": frameworks, "status": status, "note": note,
            "errors": errors}
