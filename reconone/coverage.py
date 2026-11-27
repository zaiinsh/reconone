"""Coverage tracker: endpoint x role x param matrix, computed from real data."""
ROLES = ["guest", "user", "admin", "owner"]


def run_coverage(endpoints, params, assets, urls):
    endpoint_list = sorted(endpoints.keys())
    param_list = sorted(params.keys())
    rows = []
    for path in endpoint_list:
        path_params = [p for p in param_list if p in path]
        for role in ROLES:
            rows.append({
                "endpoint": path, "role": role,
                "params": path_params,
                # Passive recon cannot test authenticated roles. That is stated, not faked.
                "status": "unchecked - needs live authenticated test",
                "proof": "discovered in JS, OpenAPI, crawl, sitemap, or archive (count %d)" % endpoints.get(path, 1),
            })
    total_endpoints = len(endpoint_list)
    endpoints_with_proof = len([p for p in endpoint_list if endpoints.get(p, 0) >= 1])
    assets_checked = 0
    assets_total = 0
    if assets.get("ips"):
        assets_checked += 1
    assets_total += 1
    if assets.get("tls", {}).get("ok"):
        assets_checked += 1
    assets_total += 1
    if assets.get("homepage", {}).get("ok"):
        assets_checked += 1
    assets_total += 1
    if assets.get("subdomains") is not None:
        assets_checked += 1
    assets_total += 1
    url_sources = 0
    if urls.get("crawled"):
        url_sources += 1
    if urls.get("sitemap_urls"):
        url_sources += 1
    if urls.get("archive_urls"):
        url_sources += 1
    endpoint_coverage = round(100.0 * endpoints_with_proof / total_endpoints, 1) if total_endpoints else 0.0
    asset_coverage = round(100.0 * assets_checked / assets_total, 1) if assets_total else 0.0
    overall = round((endpoint_coverage + asset_coverage) / 2.0, 1) if (total_endpoints or assets_total) else 0.0
    return {
        "rows": rows,
        "row_count": len(rows),
        "endpoint_count": total_endpoints,
        "param_count": len(param_list),
        "role_count": len(ROLES),
        "endpoints_with_proof": endpoints_with_proof,
        "endpoint_coverage_percent": endpoint_coverage,
        "asset_coverage_percent": asset_coverage,
        "overall_coverage_percent": overall,
        "formula": "overall = (endpoint coverage + asset coverage) / 2. Endpoint coverage = endpoints with discovery proof / total endpoints. Asset coverage = asset checks with a result / asset checks attempted (DNS, TLS, homepage, subdomains). Role rows are unchecked in this passive step by design.",
        "unchecked_rows": len(rows),
        "note": "100 percent here means 100 percent discovered and recorded, not 100 percent tested. Live role testing is the next step after this report.",
    }
