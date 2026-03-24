# geo_lookup.py
"""
IP Geolocation module.
Priority:
  1. Offline MaxMind GeoLite2-City database (no internet needed)
  2. Free ip-api.com HTTP API fallback (requires internet, no key needed)
"""
import os

try:
    import geoip2.database
    import geoip2.errors
    _GEOIP2_OK = True
except ImportError:
    _GEOIP2_OK = False

try:
    import requests
    _REQ_OK = True
except ImportError:
    _REQ_OK = False

_db_reader = None
_DB_PATH   = None

_LOCAL_IPS = frozenset({"127.0.0.1", "::1", "localhost", "local", "unknown", "-", ""})

# Simple in-memory cache to avoid redundant lookups
_cache: dict[str, dict] = {}


def _load_cfg():
    try:
        import yaml
        with open("config.yaml", "r") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


def _get_reader():
    global _db_reader, _DB_PATH
    if _db_reader:
        return _db_reader
    cfg = _load_cfg()
    path = cfg.get("geo", {}).get("geoip_db_path", "GeoLite2-City.mmdb")
    if _GEOIP2_OK and os.path.exists(path):
        try:
            _db_reader = geoip2.database.Reader(path)
            _DB_PATH   = path
        except Exception:
            _db_reader = None
    return _db_reader


def lookup_geo(ip: str) -> dict:
    """
    Return geolocation info for an IP address.

    Returns dict with keys: country, country_code, city, lat, lon, asn
    Returns {} for local/private IPs or on failure.
    """
    if ip in _LOCAL_IPS:
        return {}
    if ip in _cache:
        return _cache[ip]

    # ── Attempt 1: offline GeoLite2 database ─────────────────────────────────
    reader = _get_reader()
    if reader:
        try:
            resp = reader.city(ip)
            result = {
                "country":      resp.country.name or "",
                "country_code": resp.country.iso_code or "",
                "city":         resp.city.name or "",
                "lat":          resp.location.latitude,
                "lon":          resp.location.longitude,
                "asn":          "",
            }
            _cache[ip] = result
            return result
        except Exception:
            pass

    # ── Attempt 2: ip-api.com free HTTP API ───────────────────────────────────
    cfg = _load_cfg()
    if cfg.get("geo", {}).get("fallback_api", True) and _REQ_OK:
        try:
            r = requests.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "country,countryCode,city,lat,lon,as"},
                timeout=4,
            )
            if r.status_code == 200:
                d = r.json()
                result = {
                    "country":      d.get("country", ""),
                    "country_code": d.get("countryCode", ""),
                    "city":         d.get("city", ""),
                    "lat":          d.get("lat"),
                    "lon":          d.get("lon"),
                    "asn":          d.get("as", ""),
                }
                _cache[ip] = result
                return result
        except Exception:
            pass

    return {}
