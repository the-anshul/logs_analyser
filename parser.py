# parser.py
"""
Multi-format log parser supporting:
  - Linux/SSH syslog (auth.log, syslog)
  - Windows Security Event XML (evtx / live event viewer)
  - Apache/Nginx access logs
  - Generic IP extraction fallback
"""
import re
from datetime import datetime

# ─── Compiled Patterns ─────────────────────────────────────────────────────────

_LINUX_FAILED = re.compile(
    r'(?P<timestamp>\w{3}\s+\d+\s[\d:]+)'
    r'.*?(?:Failed password|Authentication failure|Invalid user)'
    r'.*?from\s+(?P<ip>[\d]{1,3}(?:\.[\d]{1,3}){3}|[0-9a-fA-F:]{3,39})',
    re.IGNORECASE
)

_LINUX_ACCEPTED = re.compile(
    r'(?P<timestamp>\w{3}\s+\d+\s[\d:]+)'
    r'.*?Accepted (?:password|publickey)\s+for\s+(?P<user>\S+)'
    r'\s+from\s+(?P<ip>[\d]{1,3}(?:\.[\d]{1,3}){3}|[0-9a-fA-F:]{3,39})',
    re.IGNORECASE
)

_LINUX_DISCONNECT = re.compile(
    r'(?P<timestamp>\w{3}\s+\d+\s[\d:]+)'
    r'.*?Disconnected from.*?(?P<ip>[\d]{1,3}(?:\.[\d]{1,3}){3}|[0-9a-fA-F:]{3,39})',
    re.IGNORECASE
)

_LINUX_INVALID_USER = re.compile(
    r'(?P<timestamp>\w{3}\s+\d+\s[\d:]+)'
    r'.*?Invalid user\s+(?P<user>\S+)\s+from\s+'
    r'(?P<ip>[\d]{1,3}(?:\.[\d]{1,3}){3}|[0-9a-fA-F:]{3,39})',
    re.IGNORECASE
)

_WIN_EVENT_ID = re.compile(r'<EventID>(?P<eid>\d+)</EventID>')
_WIN_IP        = re.compile(r'<Data Name="IpAddress">(?P<ip>[^<]+)</Data>')
_WIN_USER      = re.compile(r'<Data Name="TargetUserName">(?P<user>[^<]+)</Data>')
_WIN_TIMESTAMP = re.compile(r'SystemTime="(?P<ts>[^"]+)"')

_APACHE_ACCESS = re.compile(
    r'(?P<ip>[\d]{1,3}(?:\.[\d]{1,3}){3})\s+-\s+-\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+"(?P<method>\w+)\s+(?P<path>\S+)'
    r'[^"]*"\s+(?P<status>\d{3})'
)

# Windows Tabular Log Export (e.g., from PowerShell)
# Format: 8/9/2025 9:50:36 PM  4798 Information ProviderName ...
_WIN_TABULAR = re.compile(
    r'(?P<ts>\d{1,2}/\d{1,2}/\d{4}\s+[\d:]+\s+(?:AM|PM))'
    r'\s+(?P<eid>\d+)\s+\w+\s+(?P<provider>\S+)\s+(?P<msg>.*)',
    re.IGNORECASE
)

_GENERIC_IP = re.compile(
    r'(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{7,39})'
)

# Windows Event IDs of interest
_WIN_EVENT_MAP = {
    "4624": "successful_login",
    "4625": "failed_login",
    "4634": "logoff",
    "4648": "explicit_login",
    "4672": "privilege_escalation",
    "4720": "account_created",
    "4740": "account_locked",
    "4776": "credential_validation",
    "4627": "group_membership",
}

# Months for timestamp normalisation
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4,
    "may": 5, "jun": 6, "jul": 7, "aug": 8,
    "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _normalise_tabular_ts(raw: str) -> str:
    """Convert '8/9/2025 9:50:36 PM' → ISO-8601."""
    try:
        dt = datetime.strptime(raw.strip(), "%m/%d/%Y %I:%M:%S %p")
        return dt.isoformat()
    except Exception:
        return raw


def _normalise_syslog_ts(raw: str) -> str:
    """Convert 'Aug  2 03:14:22' → ISO-8601 string (current year assumed)."""
    try:
        parts = raw.split()
        month = _MONTHS.get(parts[0].lower(), 1)
        day   = int(parts[1])
        time_parts = parts[2].split(":")
        now = datetime.now()
        dt = datetime(now.year, month, day,
                      int(time_parts[0]), int(time_parts[1]), int(time_parts[2]))
        return dt.isoformat()
    except Exception:
        return raw.strip()


def _normalise_win_ts(raw: str) -> str:
    """Convert Windows XML SystemTime to ISO-8601."""
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).isoformat()
    except Exception:
        return raw


def _make_entry(timestamp, ip, event, user=None, extra=None):
    entry = {
        "timestamp": timestamp,
        "ip":        ip,
        "event":     event,
    }
    if user:
        entry["user"] = user
    if extra:
        entry.update(extra)
    return entry


def parse_log_line(line: str):
    """
    Parse a single log line from any supported format.
    Returns a dict or None if no pattern matches.
    """
    line = str(line)

    # ── Linux / SSH patterns ──────────────────────────────────────────────────
    m = _LINUX_FAILED.search(line)
    if m:
        return _make_entry(
            _normalise_syslog_ts(m.group("timestamp")),
            m.group("ip"), "failed_login"
        )

    m = _LINUX_INVALID_USER.search(line)
    if m:
        return _make_entry(
            _normalise_syslog_ts(m.group("timestamp")),
            m.group("ip"), "failed_login",
            user=m.group("user")
        )

    m = _LINUX_ACCEPTED.search(line)
    if m:
        return _make_entry(
            _normalise_syslog_ts(m.group("timestamp")),
            m.group("ip"), "successful_login",
            user=m.group("user")
        )

    m = _LINUX_DISCONNECT.search(line)
    if m:
        return _make_entry(
            _normalise_syslog_ts(m.group("timestamp")),
            m.group("ip"), "disconnect"
        )

    # ── Windows Event XML ─────────────────────────────────────────────────────
    eid_match = _WIN_EVENT_ID.search(line)
    if eid_match:
        eid   = eid_match.group("eid")
        event = _WIN_EVENT_MAP.get(eid, f"windows_event_{eid}")
        ip_m  = _WIN_IP.search(line)
        ip    = ip_m.group("ip").strip() if ip_m else "unknown"
        ts_m  = _WIN_TIMESTAMP.search(line)
        ts    = _normalise_win_ts(ts_m.group("ts")) if ts_m else "unknown"
        user_m = _WIN_USER.search(line)
        user  = user_m.group("user") if user_m else None
        # Filter out non-routable placeholders
        if ip in ("-", "::1", "127.0.0.1", "-", ""):
            ip = "local"
        return _make_entry(ts, ip, event, user=user)

    # ── Windows Tabular Log Export ────────────────────────────────────────────
    mtab = _WIN_TABULAR.search(line)
    if mtab:
        eid = mtab.group("eid")
        event = _WIN_EVENT_MAP.get(eid, f"windows_event_{eid}")
        ts = _normalise_tabular_ts(mtab.group("ts"))
        msg = mtab.group("msg")
        
        # Try to find IP in message
        ip_match = _GENERIC_IP.search(msg)
        ip = ip_match.group("ip") if ip_match else "local"
        
        return _make_entry(ts, ip, event, extra={"provider": mtab.group("provider")})

    # ── Apache / Nginx access log ─────────────────────────────────────────────
    m = _APACHE_ACCESS.match(line)
    if m:
        status = int(m.group("status"))
        event  = "http_error" if status >= 400 else "http_access"
        return _make_entry(
            m.group("timestamp"), m.group("ip"), event,
            extra={"method": m.group("method"), "path": m.group("path"),
                   "status": status}
        )

    # ── Fallback: extract bare IP ─────────────────────────────────────────────
    m = _GENERIC_IP.search(line)
    if m:
        return _make_entry("unknown", m.group("ip"), "generic_event",
                           extra={"raw": line[:200]})

    return None
