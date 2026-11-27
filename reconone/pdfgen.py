"""PDF export with reportlab. Returns (ok, path or None, error or None)."""
from pathlib import Path


def build_pdf(data, output_dir):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
    except Exception as exc:
        return False, None, "reportlab not available: %s" % exc
    path = Path(output_dir) / "report.pdf"
    try:
        styles = getSampleStyleSheet()
        story = []
        story.append(Paragraph("ReconOne report - %s" % data["domain"], styles["Title"]))
        story.append(Paragraph("Passive recon, first step. Generated %s UTC." % data.get("generated_utc", ""), styles["Normal"]))
        story.append(Spacer(1, 6 * mm))
        story.append(Paragraph("Executive summary", styles["Heading2"]))
        story.append(Paragraph(
            "Endpoints: %s. Subdomains: %s. Ranked leads: %s. Overall coverage: %s%%." % (
                len(data["jsapi"].get("endpoints", {})),
                len(data["assets"].get("subdomains", [])),
                len(data["leads"]),
                data["coverage"].get("overall_coverage_percent", 0)),
            styles["Normal"]))
        story.append(Paragraph("Top lead: %s" % (data["leads"][0]["title"] if data["leads"] else "No ranked lead found"), styles["Normal"]))
        story.append(Paragraph("Scope", styles["Heading2"]))
        story.append(Paragraph("Source: %s. Safe harbor: %s" % (
            data["scope"].get("source", ""), data["scope"].get("safe_harbor_text", "")), styles["Normal"]))
        story.append(Paragraph("Ranked leads", styles["Heading2"]))
        if data["leads"]:
            rows = [["Rank", "Title", "Severity", "Score"]]
            for lead in data["leads"][:20]:
                rows.append([str(lead["rank"]), lead["title"][:90], lead["severity"], str(lead["score"])])
            table = Table(rows, colWidths=[18 * mm, 95 * mm, 25 * mm, 18 * mm])
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2040")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("No ranked lead was found from the passive surface.", styles["Normal"]))
        story.append(Paragraph("Full checklist 2-14", styles["Heading2"]))
        story.append(Paragraph("Active checks: %s." % ("on (--active)" if data.get("active_flag") else "off (passive only, default)"), styles["Normal"]))
        for number, title, key in (("2", "Passive recon", "passive"), ("3", "Subdomain enumeration", "subdomains"),
                                   ("4", "Live hosts and ports", "livehosts"), ("5", "Technology fingerprinting", "fingerprint"),
                                   ("6", "Content discovery", "content"), ("7", "API discovery", "apidiscovery"),
                                   ("8", "JavaScript analysis", "jsanalysis"), ("9", "Parameter discovery", "params"),
                                   ("10", "Auth mapping", "authmap"), ("11", "Cloud assets", "cloud"),
                                   ("12", "Email and DNS", "emaildns"), ("13", "Expanding the target", "expand"),
                                   ("14", "Automation and monitoring", "monitor")):
            section = data.get(key) or {}
            story.append(Paragraph("%s. %s: %s - %s" % (number, title, section.get("status", "not run"), section.get("note", "")), styles["Normal"]))
        ai = data.get("ai") or {}
        if ai:
            story.append(Paragraph("AI review (optional)", styles["Heading2"]))
            story.append(Paragraph("Status: %s. %s" % (ai.get("status", "skipped"), ai.get("note", "")), styles["Normal"]))
            if ai.get("business_explanation"):
                story.append(Paragraph("Business logic: %s" % ai["business_explanation"], styles["Normal"]))
        browser = data.get("browser") or {}
        if browser:
            story.append(Paragraph("Browser rendering (optional)", styles["Heading2"]))
            story.append(Paragraph("Status: %s. %s" % (browser.get("status", "skipped"), browser.get("note", "")), styles["Normal"]))
        diff = data.get("diff")
        if diff:
            story.append(Paragraph("Diff vs an older run", styles["Heading2"]))
            story.append(Paragraph("New endpoints: %s. Removed endpoints: %s. New leads: %s. Changed leads: %s." % (
                diff["summary"]["new_endpoints"], diff["summary"]["removed_endpoints"],
                diff["summary"]["new_leads"], diff["summary"]["changed_leads"]), styles["Normal"]))
        story.append(Paragraph("Coverage proof", styles["Heading2"]))
        story.append(Paragraph(data["coverage"].get("formula", ""), styles["Normal"]))
        story.append(Paragraph("Overall coverage: %s%%. Matrix rows: %s." % (
            data["coverage"].get("overall_coverage_percent", 0),
            data["coverage"].get("row_count", 0)), styles["Normal"]))
        story.append(Paragraph("Module status", styles["Heading2"]))
        for name, info in data["module_status"].items():
            story.append(Paragraph("%s: %s - %s" % (name, info.get("status", ""), info.get("note", "")), styles["Normal"]))
        doc = SimpleDocTemplate(str(path), pagesize=A4, topMargin=18 * mm, bottomMargin=18 * mm)
        doc.build(story)
        return True, path, None
    except Exception as exc:
        return False, None, "%s: %s" % (type(exc).__name__, str(exc)[:300])
