"""Diff mode: compare two ReconOne runs and report new, changed, and removed items."""
import json
from pathlib import Path


def load_report(path):
    """Accept an output folder (containing report.json) or a report.json file."""
    given = Path(path)
    if given.is_dir():
        given = given / "report.json"
    if not given.is_file():
        return None, "no report.json found at %s" % path
    try:
        data = json.loads(given.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, "could not read %s: %s" % (given, exc)
    if not isinstance(data, dict) or "domain" not in data:
        return None, "%s is not a ReconOne report.json" % given
    return data, None


def _set_of(mapping):
    return set(mapping.keys()) if isinstance(mapping, dict) else set()


def _lead_map(leads):
    result = {}
    for lead in leads or []:
        if isinstance(lead, dict) and lead.get("title"):
            result[lead["title"]] = lead.get("score", 0)
    return result


def compare_reports(old, new):
    old_endpoints = _set_of(old.get("jsapi", {}).get("endpoints", {}))
    new_endpoints = _set_of(new.get("jsapi", {}).get("endpoints", {}))
    old_subs = set(old.get("assets", {}).get("subdomains", []))
    new_subs = set(new.get("assets", {}).get("subdomains", []))
    old_ips = set(old.get("assets", {}).get("ips", []))
    new_ips = set(new.get("assets", {}).get("ips", []))
    old_params = _set_of(old.get("jsapi", {}).get("params", {}))
    new_params = _set_of(new.get("jsapi", {}).get("params", {}))
    old_leads = _lead_map(old.get("leads", []))
    new_leads = _lead_map(new.get("leads", []))
    changed_leads = []
    for title in sorted(set(old_leads) & set(new_leads)):
        if old_leads[title] != new_leads[title]:
            changed_leads.append({"title": title, "old_score": old_leads[title], "new_score": new_leads[title]})
    return {
        "old_domain": old.get("domain", ""),
        "new_domain": new.get("domain", ""),
        "old_generated": old.get("generated_utc", ""),
        "new_generated": new.get("generated_utc", ""),
        "same_domain": old.get("domain", "") == new.get("domain", ""),
        "endpoints": {"new": sorted(new_endpoints - old_endpoints),
                      "removed": sorted(old_endpoints - new_endpoints),
                      "unchanged": sorted(old_endpoints & new_endpoints)},
        "subdomains": {"new": sorted(new_subs - old_subs),
                       "removed": sorted(old_subs - new_subs),
                       "unchanged": sorted(old_subs & new_subs)},
        "ips": {"new": sorted(new_ips - old_ips),
                "removed": sorted(old_ips - new_ips),
                "unchanged": sorted(old_ips & new_ips)},
        "params": {"new": sorted(new_params - old_params),
                   "removed": sorted(old_params - new_params),
                   "unchanged": sorted(old_params & new_params)},
        "leads": {"new": sorted(set(new_leads) - set(old_leads)),
                  "removed": sorted(set(old_leads) - set(new_leads)),
                  "changed": changed_leads,
                  "unchanged": sorted(set(old_leads) & set(new_leads))},
        "summary": {
            "new_endpoints": len(new_endpoints - old_endpoints),
            "removed_endpoints": len(old_endpoints - new_endpoints),
            "new_subdomains": len(new_subs - old_subs),
            "removed_subdomains": len(old_subs - new_subs),
            "new_leads": len(set(new_leads) - set(old_leads)),
            "removed_leads": len(set(old_leads) - set(new_leads)),
            "changed_leads": len(changed_leads),
        },
    }


def build_diff_markdown(diff):
    summary = diff["summary"]
    lines = ["# ReconOne diff - %s" % diff["new_domain"], "",
             "Old run: %s. New run: %s." % (diff["old_generated"], diff["new_generated"]),
             "Same domain: %s." % ("yes" if diff["same_domain"] else "no - check that both runs used the same target"),
             "",
             "## Summary", "",
             "- New endpoints: %s" % summary["new_endpoints"],
             "- Removed endpoints: %s" % summary["removed_endpoints"],
             "- New subdomains: %s" % summary["new_subdomains"],
             "- Removed subdomains: %s" % summary["removed_subdomains"],
             "- New leads: %s" % summary["new_leads"],
             "- Removed leads: %s" % summary["removed_leads"],
             "- Changed leads: %s" % summary["changed_leads"], ""]
    for section, label in (("endpoints", "Endpoints"), ("subdomains", "Subdomains"),
                           ("ips", "IPs"), ("params", "Parameters"), ("leads", "Leads")):
        lines.append("## %s" % label)
        lines.append("")
        lines.append("- New: %s" % (", ".join(diff[section]["new"]) or "none"))
        lines.append("- Removed: %s" % (", ".join(diff[section]["removed"]) or "none"))
        if section == "leads":
            for item in diff[section]["changed"]:
                lines.append("- Changed: %s (score %s to %s)" % (item["title"], item["old_score"], item["new_score"]))
        lines.append("")
    return "\n".join(lines)


def write_diff_outputs(diff, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "diff.json").write_text(json.dumps(diff, indent=2), encoding="utf-8")
    (output_dir / "diff.md").write_text(build_diff_markdown(diff), encoding="utf-8")
    return output_dir
