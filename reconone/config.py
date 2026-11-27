"""Config file support with sensible defaults. No config file is required."""
import json
import os
from pathlib import Path

DEFAULTS = {
    "timeout": 8,
    "source_timeout": 8,
    "parallel_workers": 6,
    "rate_limit_seconds": 0.2,
    "depth": 2,
    "max_pages": 30,
    "max_js_files": 10,
    "max_js_bytes": 500000,
    "max_archive_urls": 200,
    "colour": True,
    "browser": False,
    "browser_timeout": 30,
    "ai": False,
    "ai_provider": "openai",
    "ai_model": "gpt-4o-mini",
    "ai_base_url": "https://api.openai.com/v1",
    "ai_api_key": None,
    "ai_timeout": 30,
    "user_agent": "ReconOne/1.0 (passive recon; read-only)",
}

CONFIG_NAMES = ["reconone.json", ".reconone.json"]


def find_config(start=None):
    """Look for a config file in cwd, then home, then the given start dir."""
    candidates = []
    if start:
        candidates.append(Path(start))
    candidates.append(Path.cwd())
    candidates.append(Path.home())
    for base in candidates:
        for name in CONFIG_NAMES:
            path = Path(base) / name
            if path.is_file():
                return path
    return None


def load_config(path=None, overrides=None):
    """Return (config dict, source description, warnings list)."""
    config = dict(DEFAULTS)
    warnings = []
    source = "built-in defaults"
    cfg_path = None
    if path:
        cfg_path = Path(path)
        if not cfg_path.is_file():
            warnings.append("config file not found: %s, using defaults" % path)
        else:
            source = str(cfg_path)
    else:
        cfg_path = find_config()
        if cfg_path:
            source = str(cfg_path)
    if cfg_path and cfg_path.is_file():
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                warnings.append("config file is not a JSON object, using defaults")
            else:
                for key, value in raw.items():
                    if key in DEFAULTS:
                        config[key] = value
                    else:
                        warnings.append("unknown config key ignored: %s" % key)
        except Exception as exc:
            warnings.append("config file could not be read (%s), using defaults" % exc)
    if overrides:
        for key, value in overrides.items():
            if value is not None and key in DEFAULTS:
                config[key] = value
    # Validate numeric values so a bad config cannot crash a run.
    try:
        config["timeout"] = max(3, min(30, int(config["timeout"])))
    except Exception:
        config["timeout"] = DEFAULTS["timeout"]
        warnings.append("invalid timeout in config, reset to 8")
    try:
        config["source_timeout"] = max(3, min(30, int(config.get("source_timeout", config["timeout"]))))
    except Exception:
        config["source_timeout"] = config["timeout"]
    try:
        config["parallel_workers"] = max(1, min(12, int(config.get("parallel_workers", 6))))
    except Exception:
        config["parallel_workers"] = 6
    try:
        config["depth"] = max(0, min(3, int(config["depth"])))
    except Exception:
        config["depth"] = DEFAULTS["depth"]
    try:
        config["max_pages"] = max(1, min(200, int(config["max_pages"])))
    except Exception:
        config["max_pages"] = DEFAULTS["max_pages"]
    try:
        config["rate_limit_seconds"] = max(0.0, float(config["rate_limit_seconds"]))
    except Exception:
        config["rate_limit_seconds"] = DEFAULTS["rate_limit_seconds"]
    return config, source, warnings


def sample_config_text():
    return json.dumps(DEFAULTS, indent=2) + "\n"


def env_api_keys():
    """Optional keys only. The tool works fully without any of them."""
    keys = {}
    for name in ("RECONONE_SHODAN_KEY", "RECONONE_GITHUB_TOKEN", "RECONONE_HACKERONE_TOKEN",
                 "RECONONE_AI_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        value = os.environ.get(name)
        if value:
            keys[name] = value
    return keys
