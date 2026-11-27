"""URL discovery: limited live crawl, sitemap, robots, Wayback CDX.

1.2.0: Wayback CDX gets one short retry (8s) and, when it fails,
Common Crawl is used as the archive fallback instead of leaving
archive_urls empty. The source actually used is recorded.
"""
import json
import re
from collections import deque

from .utils import http_get, http_get_with_retry, normalise_url, same_host

LINK_RE = re.compile(r"""href=["']([^"']+)["']""", re.I)
CC_INDEXES = ("CC-MAIN-2025-30-index", "CC-MAIN-2025-18-index")


def _commoncrawl_urls(domain, timeout, limiter, errors):
    """Archive URLs from Common Crawl. Returns (urls set, index or '')."""
    urls = set()
    for index in CC_INDEXES:
        resp = http_get_with_retry(
            "https://index.commoncrawl.org/%s-index?url=*.%s&output=json" % (index, domain),
            timeout=min(timeout, 8), limiter=limiter, retries=1, _get=http_get)
        if resp["ok"] and resp["status"] == 200:
            try:
                for line in resp["text"].splitlines():
                    try:
                        url = json.loads(line).get("url", "")
                        if url:
                            urls.add(url)
                    except Exception:
                        continue
                if urls:
                    return urls, index
            except Exception as exc:
                errors.append("Common Crawl %s parse failed: %s" % (index, exc))
        else:
            errors.append("Common Crawl %s failed: %s" % (index, resp["error"] or ("HTTP %s" % resp["status"])))
    return urls, ""


def run_urls(domain, homepage_text, homepage_url, sitemap_urls, robots_text,
             timeout=15, limiter=None, depth=2, max_pages=30, max_archive_urls=200):
    result = {"crawled": [], "sitemap_urls": list(sitemap_urls or []),
              "robots_paths": [], "archive_urls": [], "status": "ok", "errors": [],
              "archive_source": ""}
    for line in (robots_text or "").splitlines():
        line = line.strip()
        if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
            result["robots_paths"].append(line[:200])
    # Limited same-host crawl, BFS, depth capped.
    start = homepage_url or ("https://" + domain + "/")
    seen = {start}
    queue = deque([(start, 0)])
    crawled = []
    while queue and len(crawled) < max_pages:
        url, level = queue.popleft()
        crawled.append(url)
        if level >= depth:
            continue
        fetched = http_get(url, timeout=timeout, limiter=limiter)
        if not fetched["ok"]:
            result["errors"].append("crawl fetch failed %s: %s" % (url, fetched["error"]))
            continue
        for link in LINK_RE.findall(fetched["text"] or ""):
            full = normalise_url(url, link)
            if full and same_host(full, domain) and full not in seen:
                seen.add(full)
                queue.append((full, level + 1))
    result["crawled"] = crawled
    # Wayback CDX, no key needed; one short retry, then Common Crawl.
    # The two archive sources are independent, so they are fetched in
    # parallel and merged; a slow Wayback no longer stalls Common Crawl.
    from concurrent.futures import ThreadPoolExecutor

    def _wayback_fetch():
        cdx = ("https://web.archive.org/cdx/search/cdx?url=%s/*&output=json"
               "&limit=%d&collapse=urlkey&filter=statuscode:200" % (domain, max_archive_urls))
        archived = http_get_with_retry(cdx, timeout=min(timeout, 8), limiter=limiter,
                                       retries=1, _get=http_get)
        urls, errs = [], []
        if archived["ok"] and archived["status"] == 200:
            try:
                rows = json.loads(archived["text"])
                for row in rows[1:]:
                    if len(row) >= 3:
                        urls.append(row[2])
                return sorted(set(urls))[:max_archive_urls], "Wayback CDX", errs
            except Exception as exc:
                errs.append("Wayback parse failed: %s" % exc)
                return [], "Wayback CDX", errs
        errs.append("Wayback CDX failed: %s" % (archived["error"] or ("HTTP %s" % archived["status"])))
        return [], "Wayback CDX", errs

    def _cc_fetch():
        errs = []
        cc_urls, cc_index = _commoncrawl_urls(domain, timeout, limiter, errs)
        if cc_urls:
            return sorted(cc_urls)[:max_archive_urls], "Common Crawl %s" % cc_index, errs
        return [], "Common Crawl", errs

    merged, sources_ok, cc_errs = set(), [], []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for found, label, errs in pool.map(lambda fn: fn(), (_wayback_fetch, _cc_fetch)):
            if found:
                merged.update(found)
                sources_ok.append(label)
            result["errors"].extend(errs)
    result["archive_urls"] = sorted(merged)[:max_archive_urls]
    if sources_ok:
        result["archive_source"] = " + ".join(sources_ok)
    else:
        result["archive_source"] = "Wayback CDX + Common Crawl (both failed, see errors)"
    if result["errors"]:
        result["status"] = "partial"
    return result
