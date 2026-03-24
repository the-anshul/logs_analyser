# threat_intel.py
"""
Threat Intelligence module.
Supports:
  - AbuseIPDB API (requires free API key in config.yaml)
  - Local JSON cache to avoid redundant API calls / rate limits
  - Automatic blocklist seeding for high-confidence IPs
"""
import json
import os
import time
from datetime import datetime, timedelta

try:
    import requests
    _REQ_OK = True
except ImportError:
    _REQ_OK = False


_CACHE_FILE = "threat_intel_cache.json"
_cache: dict = {}


def _load_cache():
    global _cache
    if os.path.exists(_CACHE_FILE):
        try:
            with open(_CACHE_FILE, "r") as f:
                _cache = json.load(f)
        except Exception:
            _cache = {}


def _save_cache():
    try:
        with open(_CACHE_FILE, "w") as f:
            json.dump(_cache, f, indent=2)
    except Exception:
        pass


def _load_cfg():
    try:
        import yaml
        with open("config.yaml", "r") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def lookup_ip(ip: str) -> dict:
    """
    Look up an IP against threat intelligence sources.

    Returns a dict with:
        abuse_confidence (int 0–100)
        categories       (list of str)
        country_code     (str)
        is_whitelisted   (bool)
        source           (str)
    """
    if ip in ("unknown", "local", "::1", "127.0.0.1", "-", ""):
        return {}

    _load_cache()
    cfg = _load_cfg()
    ti_cfg = cfg.get("threat_intel", {})

    if not ti_cfg.get("enabled", False):
        return {}

    # ── Check cache ───────────────────────────────────────────────────────────
    ttl_hours = ti_cfg.get("cache_ttl_hours", 24)
    cached = _cache.get(ip)
    if cached:
        cached_at = datetime.fromisoformat(cached.get("_cached_at", "1970-01-01"))
        if datetime.now() - cached_at < timedelta(hours=ttl_hours):
            return {k: v for k, v in cached.items() if not k.startswith("_")}

    # ── AbuseIPDB API ─────────────────────────────────────────────────────────
    api_key = ti_cfg.get("abuseipdb_api_key", "")
    if not api_key or api_key == "YOUR_API_KEY_HERE" or not _REQ_OK:
        return {}

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 30},
            timeout=5,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result = {
                "abuse_confidence": data.get("abuseConfidenceScore", 0),
                "categories":       data.get("usageType", "").split(", "),
                "country_code":     data.get("countryCode", ""),
                "is_whitelisted":   data.get("isWhitelisted", False),
                "total_reports":    data.get("totalReports", 0),
                "source":           "abuseipdb",
            }
            # Cache result
            _cache[ip] = result.copy()
            _cache[ip]["_cached_at"] = datetime.now().isoformat()
            _save_cache()

            # Auto-add to blocklist if high confidence
            if result["abuse_confidence"] >= 75:
                try:
                    from blocklist import add_to_blocklist
                    add_to_blocklist(ip, f"AbuseIPDB confidence {result['abuse_confidence']}%")
                except Exception:
                    pass

            return result
        elif resp.status_code == 429:
            print("[WARN] AbuseIPDB rate limit reached. Using cache only.")
    except Exception as e:
        print(f"[WARN] Threat intel lookup failed for {ip}: {e}")

    return {}
