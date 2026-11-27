"""Lead ranking: score from evidence in the recon data, with a repro template."""
import re

REPRO_TEMPLATE = (
    "1. Open the source listed in the evidence.\n"
    "2. Confirm the endpoint, object, or secret is real and in scope.\n"
    "3. Test live with two separate accounts or orgs where a role or owner check is involved.\n"
    "4. Record request, response, status code, and time. Do not touch other users data.\n"
    "5. Duplicate-check the behaviour against disclosed reports before writing it up.")


def _score_for(kind, evidence):
    table = {
        "secret in JS": 72, "owner binding": 82, "token lifecycle": 86,
        "openapi": 58, "graphql": 64, "admin endpoint": 68,
        "archive URL": 42, "sitemap endpoint": 38,
    }
    return table.get(kind, 40)


def run_ranking(endpoints, secret_hits, business, openapi, graphql):
    leads = []
    for hit in secret_hits:
        leads.append({
            "title": "Secret-like pattern in client-side code: %s" % hit["kind"],
            "score": _score_for("secret in JS", hit),
            "severity": "High" if _score_for("secret in JS", hit) >= 70 else "Medium",
            "reason": "A %s pattern was found in %s. If it is a real credential, it is usable by anyone who loads the page." % (hit["kind"], hit["source"]),
            "evidence": hit["evidence"] + " Value redacted: " + hit["value"],
            "repro": REPRO_TEMPLATE,
        })
    for path in business.get("owner_binding_candidates", []):
        leads.append({
            "title": "Owner-binding candidate: %s" % path,
            "score": _score_for("owner binding", path),
            "severity": "High",
            "reason": "The URL carries an object ID. If the server does not check that the caller owns that object, one user can read or change another user's data.",
            "evidence": "Endpoint discovered in recon: %s" % path,
            "repro": REPRO_TEMPLATE,
        })
    for doc in openapi or []:
        if doc.get("path_count"):
            leads.append({
                "title": "OpenAPI / Swagger docs exposed: %s" % doc["url"],
                "score": _score_for("openapi", doc),
                "severity": "Medium",
                "reason": "Public API docs list %d paths. They may expose internal or admin operations that are not in the UI." % doc["path_count"],
                "evidence": "OpenAPI doc returned HTTP 200 with %d paths" % doc["path_count"],
                "repro": REPRO_TEMPLATE,
            })
    for item in graphql or []:
        leads.append({
            "title": "GraphQL endpoint candidate: %s" % item["url"],
            "score": _score_for("graphql", item),
            "severity": "Medium",
            "reason": "A GraphQL endpoint responds to a probe. Check whether introspection is enabled and whether any field lacks an owner or role check.",
            "evidence": "GET probe returned HTTP %s" % item["status"],
            "repro": REPRO_TEMPLATE,
        })
    for path in endpoints.keys():
        if re.search(r"admin|internal|debug|manage", path, re.I):
            leads.append({
                "title": "Admin or internal endpoint name: %s" % path,
                "score": _score_for("admin endpoint", path),
                "severity": "Medium",
                "reason": "The path name suggests an admin or internal operation. Check whether it is reachable without an admin role.",
                "evidence": "Endpoint discovered in recon: %s" % path,
                "repro": REPRO_TEMPLATE,
            })
    # Lifecycle lead, derived from business logic, once per run when evidence exists.
    if business.get("lifecycle_states"):
        leads.append({
            "title": "Token / session lifecycle: %s" % ", ".join(business["lifecycle_states"][:5]),
            "score": _score_for("token lifecycle", business),
            "severity": "High",
            "reason": "Lifecycle words appear in the surface: %s. Old tokens or sessions must stop working after rotation, revocation, or deactivation. That is where CWE-613 findings live." % ", ".join(business["lifecycle_states"]),
            "evidence": "Lifecycle states inferred from endpoints and page text: %s" % ", ".join(business["lifecycle_states"]),
            "repro": REPRO_TEMPLATE,
        })
    seen = set()
    unique = []
    for lead in sorted(leads, key=lambda item: -item["score"]):
        key = lead["title"]
        if key in seen:
            continue
        seen.add(key)
        unique.append(lead)
    for index, lead in enumerate(unique, start=1):
        lead["rank"] = index
    return unique
