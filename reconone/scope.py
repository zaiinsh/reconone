"""Scope parser. Reads a program policy URL or text file if given."""
import re

from .utils import http_get

TIER_WORDS = ["critical", "high", "medium", "low", "informational", "p1", "p2", "p3", "p4", "p5"]
BOUNTY_RE = re.compile(r"\$[\d,]+(?:\s*[-–]\s*\$[\d,]+)?")
OUT_MARKERS = ["out of scope", "out-of-scope", "not in scope", "excluded", "not eligible"]
IN_MARKERS = ["in scope", "in-scope", "eligible", "scope includes"]


def parse_policy_text(text, source):
    text = text or ""
    lowered = text.lower()
    in_scope = []
    out_scope = []
    for line in text.splitlines():
        line = line.strip()
        if not line or len(line) > 300:
            continue
        low = line.lower()
        if any(m in low for m in OUT_MARKERS):
            out_scope.append(line)
        elif any(m in low for m in IN_MARKERS):
            in_scope.append(line)
    safe_harbor = any(p in lowered for p in ["safe harbor", "safe harbour", "good faith"])
    tiers = []
    for word in TIER_WORDS:
        if word in lowered:
            tiers.append(word)
    bounties = sorted({amount.rstrip(",.") for amount in BOUNTY_RE.findall(text)})[:10]
    return {
        "source": source,
        "in_scope": in_scope[:20],
        "out_of_scope": out_scope[:20],
        "safe_harbor": safe_harbor,
        "safe_harbor_text": "mentioned" if safe_harbor else "not found in policy text",
        "bounty_tiers": sorted(set(tiers)),
        "bounty_amounts": bounties,
        "status": "ok",
        "detail": "parsed",
        "error": None,
    }


def run_scope(domain, policy=None, timeout=15, limiter=None):
    """policy may be a URL, a file path, or raw text. None means assumed defaults."""
    if policy is None:
        return {
            "source": "assumed defaults (no policy supplied)",
            "in_scope": ["https://%s and its subdomains (assumed, verify against the real program policy)" % domain],
            "out_of_scope": ["Anything not listed here (assumed, verify against the real program policy)"],
            "safe_harbor": False,
            "safe_harbor_text": "unknown - no policy supplied, do not assume safe harbor",
            "bounty_tiers": [],
            "bounty_amounts": [],
            "status": "ok",
            "detail": "assumed",
            "error": None,
        }
    if policy.startswith("http://") or policy.startswith("https://"):
        result = http_get(policy, timeout=timeout, limiter=limiter)
        if not result["ok"]:
            return {"source": policy, "in_scope": [], "out_of_scope": [],
                    "safe_harbor": False, "safe_harbor_text": "policy fetch failed",
                    "bounty_tiers": [], "bounty_amounts": [],
                    "status": "failed", "error": result["error"]}
        text = re.sub(r"<[^>]+>", " ", result["text"])
        parsed = parse_policy_text(text, policy)
        parsed["detail"] = "parsed from URL"
        return parsed
    try:
        from pathlib import Path
        path = Path(policy)
        if path.is_file():
            parsed = parse_policy_text(path.read_text(encoding="utf-8", errors="ignore"), str(path))
            parsed["detail"] = "parsed from file"
            return parsed
    except Exception as exc:
        return {"source": policy, "in_scope": [], "out_of_scope": [],
                "safe_harbor": False, "safe_harbor_text": "policy read failed",
                "bounty_tiers": [], "bounty_amounts": [],
                "status": "failed", "error": str(exc)}
    parsed = parse_policy_text(policy, "inline text")
    parsed["detail"] = "parsed from inline text"
    return parsed
