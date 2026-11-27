"""Optional AI enrichment. Core ranking works fully without AI or any key.

1.2.0: a missing key still skips gracefully; an invalid key (HTTP 401)
and a timeout are now reported distinctly, and a timed-out call is
retried once with the same short timeout instead of failing outright.
The key value is never logged.
"""
import json
import os

import requests

AI_ENV_VARS = ("RECONONE_AI_KEY", "OPENAI_API_KEY", "RECONONE_OPENAI_API_KEY",
               "ANTHROPIC_API_KEY", "RECONONE_ANTHROPIC_API_KEY")


def find_ai_key(config=None, cli_key=None):
    """Return (key, provider, source) or (None, None, None). The key value is never logged."""
    config = config or {}
    if cli_key:
        return cli_key, str(config.get("ai_provider") or "openai"), "CLI --ai-key"
    cfg_key = config.get("ai_api_key")
    if cfg_key:
        return str(cfg_key), str(config.get("ai_provider") or "openai"), "config ai_api_key"
    for name in AI_ENV_VARS:
        value = os.environ.get(name)
        if value:
            provider = "anthropic" if "ANTHROPIC" in name else "openai"
            return value, provider, "env %s" % name
    return None, None, None


def _compact_summary(domain, leads, business, jsapi):
    summary = {
        "domain": domain,
        "roles": (business or {}).get("roles", []),
        "data_objects": (business or {}).get("data_objects", []),
        "lifecycle": (business or {}).get("lifecycle_states", []),
        "owner_binding_candidates": (business or {}).get("owner_binding_candidates", [])[:20],
        "endpoints": sorted((jsapi or {}).get("endpoints", {}).keys())[:80],
        "params": sorted((jsapi or {}).get("params", {}).keys())[:40],
        "openapi_paths": [],
        "graphql": (jsapi or {}).get("graphql", []),
        "leads": [{"title": lead.get("title", ""), "score": lead.get("score", 0),
                   "severity": lead.get("severity", ""), "reason": lead.get("reason", "")}
                  for lead in (leads or [])[:20]],
    }
    for doc in (jsapi or {}).get("openapi", []):
        summary["openapi_paths"].extend(doc.get("paths", [])[:40])
    text = json.dumps(summary, indent=2)
    return text[:8000]


def _post_json(url, body, headers, timeout, retries=1):
    """POST JSON, retrying once on timeout only. Returns (resp, error).

    ``resp`` is the requests Response on any HTTP answer (including
    401/429/500, which the caller interprets); ``error`` is a string
    only when no HTTP answer arrived at all.
    """
    last_error = None
    for attempt in range(retries + 1):
        try:
            return requests.post(url, json=body, timeout=timeout, headers=headers), None
        except requests.exceptions.Timeout:
            last_error = "AI request timed out after %ss (attempt %d of %d)" % (
                timeout, attempt + 1, retries + 1)
        except requests.exceptions.ConnectionError as exc:
            return None, "AI request failed: connection error: %s" % str(exc)[:200]
        except Exception as exc:
            return None, "AI request failed: %s: %s" % (type(exc).__name__, str(exc)[:200])
    return None, last_error


def _check_http(resp, provider):
    """Interpret a non-200 AI response with a specific, honest reason."""
    if resp.status_code == 401:
        return "AI provider returned HTTP 401: the API key was rejected (invalid or revoked key). Check RECONONE_AI_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY."
    if resp.status_code == 429:
        return "AI provider returned HTTP 429: rate limited. Wait and re-run with --ai."
    return "AI provider returned HTTP %s: %s" % (resp.status_code, resp.text[:300])
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"business_explanation": text[:3000], "owner_binding_explanation": "",
            "lead_enrichment": [], "duplicate_notes": text[:1000]}


def _call_openai(key, base_url, model, prompt, timeout):
    url = (base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
    body = {"model": model,
            "messages": [
                {"role": "system", "content": "You are a senior penetration tester reviewing passive recon. Reply with JSON only. Do not invent endpoints, credentials, or reports. If you are unsure, say so."},
                {"role": "user", "content": prompt}],
            "temperature": 0.2}
    resp, error = _post_json(url, body, {"Authorization": "Bearer " + key,
                                         "Content-Type": "application/json"}, timeout)
    if error:
        return None, error
    if resp.status_code != 200:
        return None, _check_http(resp, "openai")
    try:
        content = resp.json()["choices"][0]["message"]["content"]
    except Exception as exc:
        return None, "AI response could not be parsed: %s" % exc
    return _parse_ai_content(content), None


def _call_anthropic(key, model, prompt, timeout):
    url = "https://api.anthropic.com/v1/messages"
    body = {"model": model, "max_tokens": 2000,
            "messages": [{"role": "user", "content": prompt}]}
    resp, error = _post_json(url, body, {"x-api-key": key, "anthropic-version": "2023-06-01",
                                         "Content-Type": "application/json"}, timeout)
    if error:
        return None, error
    if resp.status_code != 200:
        return None, _check_http(resp, "anthropic")
    try:
        parts = resp.json().get("content", [])
        content = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
    except Exception as exc:
        return None, "AI response could not be parsed: %s" % exc
    return _parse_ai_content(content), None


def run_ai(domain, leads, business, jsapi, config=None, cli_key=None, timeout=30):
    """Enrich leads with AI when a key is available. Otherwise skip gracefully."""
    config = config or {}
    key, provider, source = find_ai_key(config, cli_key)
    if not key or not str(key).strip():
        return {"status": "skipped", "provider": str(config.get("ai_provider") or "openai"),
                "model": str(config.get("ai_model") or "gpt-4o-mini"),
                "error": None,
                "note": "AI skipped: no API key found. Set RECONONE_AI_KEY or OPENAI_API_KEY, or set ai_api_key in reconone.json, then re-run with --ai. Core ranking was used instead.",
                "business_explanation": "", "owner_binding_explanation": "",
                "lead_enrichment": [], "duplicate_notes": ""}
    model = str(config.get("ai_model") or ("claude-3-5-sonnet-20241022" if provider == "anthropic" else "gpt-4o-mini"))
    summary = _compact_summary(domain, leads, business, jsapi)
    prompt = (
        "Review this passive recon summary and reply with JSON only, with keys: "
        "business_explanation, owner_binding_explanation, duplicate_notes, lead_enrichment. "
        "lead_enrichment is a list of objects with title (exact lead title from the summary), "
        "ai_score (0-100 by real impact), ai_reason (one sentence), ai_repro (numbered live test steps, "
        "two accounts where a role or owner check is involved, no other users data). "
        "business_explanation explains the business logic and what data is most sensitive in 3-5 sentences. "
        "owner_binding_explanation explains which owner-binding candidates matter most and why, in 3-5 sentences. "
        "duplicate_notes lists which lead types are most often duplicates and what to check first, in 2-3 sentences. "
        "Summary:\n" + summary)
    if provider == "anthropic":
        parsed, error = _call_anthropic(key, model, prompt, timeout)
    else:
        parsed, error = _call_openai(key, str(config.get("ai_base_url") or "https://api.openai.com/v1"), model, prompt, timeout)
    if error:
        return {"status": "failed", "provider": provider, "model": model, "error": error,
                "note": "AI failed, core ranking was used instead. The key source was %s; the key value was not logged." % source,
                "business_explanation": "", "owner_binding_explanation": "",
                "lead_enrichment": [], "duplicate_notes": ""}
    enrichment = parsed.get("lead_enrichment", []) if isinstance(parsed, dict) else []
    if not isinstance(enrichment, list):
        enrichment = []
    return {"status": "ok", "provider": provider, "model": model, "error": None,
            "note": "AI enrichment applied from %s. Core leads were kept; AI scores only re-ranked them." % source,
            "business_explanation": str(parsed.get("business_explanation", ""))[:3000],
            "owner_binding_explanation": str(parsed.get("owner_binding_explanation", ""))[:3000],
            "lead_enrichment": enrichment, "duplicate_notes": str(parsed.get("duplicate_notes", ""))[:2000]}


def apply_ai_enrichment(leads, ai_result):
    """Apply AI scores to a copy of the leads list and re-rank. Core scores are kept as core_score."""
    if not ai_result or ai_result.get("status") != "ok":
        return leads
    by_title = {}
    for item in ai_result.get("lead_enrichment", []):
        if isinstance(item, dict) and item.get("title"):
            by_title[item["title"]] = item
    enriched = []
    for lead in leads:
        copy = dict(lead)
        copy["core_score"] = copy.get("score", 0)
        item = by_title.get(copy.get("title", ""))
        if item:
            try:
                ai_score = int(item.get("ai_score", copy["core_score"]))
                copy["score"] = max(0, min(100, ai_score))
            except Exception:
                pass
            if item.get("ai_reason"):
                copy["ai_reason"] = str(item["ai_reason"])[:500]
            if item.get("ai_repro"):
                copy["ai_repro"] = str(item["ai_repro"])[:2000]
        enriched.append(copy)
    enriched.sort(key=lambda item: -item.get("score", 0))
    for index, lead in enumerate(enriched, start=1):
        lead["rank"] = index
    return enriched
