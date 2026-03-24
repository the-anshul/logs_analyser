# alert_manager.py
"""
Severity-aware alert manager.
Supports:
  - Colour-coded console output (colorama)
  - Windows toast notifications (plyer)
  - Email alerts (SMTP, configured via config.yaml)
"""
import smtplib
from email.mime.text import MIMEText
from datetime import datetime

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    _COLOR = True
except ImportError:
    _COLOR = False

try:
    from plyer import notification as _plyer_notify
    _TOAST = True
except ImportError:
    _TOAST = False

# ─── Severity colours ──────────────────────────────────────────────────────────
_SEV_COLORS = {
    "CRITICAL": (Fore.RED    if _COLOR else "", "🔴"),
    "WARNING":  (Fore.YELLOW if _COLOR else "", "🟡"),
    "INFO":     (Fore.CYAN   if _COLOR else "", "🟢"),
}
_RESET = Style.RESET_ALL if _COLOR else ""

# ─── Config (loaded lazily) ────────────────────────────────────────────────────
_cfg = None

def _load_cfg():
    global _cfg
    if _cfg is None:
        try:
            import yaml
            with open("config.yaml", "r") as f:
                _cfg = yaml.safe_load(f)
        except Exception:
            _cfg = {}
    return _cfg


def _cfg_val(*keys, default=None):
    d = _load_cfg()
    for k in keys:
        if isinstance(d, dict):
            d = d.get(k)
        else:
            return default
    return d if d is not None else default


# ─── Public API ────────────────────────────────────────────────────────────────

def send_alert(ip: str, count: int, severity: str = "CRITICAL",
               reason: str = "", geo: dict = None):
    """
    Dispatch an alert through all enabled channels.

    Args:
        ip:       Source IP address
        count:    Number of events from this IP
        severity: 'CRITICAL', 'WARNING', or 'INFO'
        reason:   Human-readable description
        geo:      Optional dict with 'country', 'city' keys
    """
    cfg = _load_cfg()
    alerts_cfg = cfg.get("alerts", {})

    colour, badge = _SEV_COLORS.get(severity, ("", "⚪"))
    geo_str = ""
    if geo and isinstance(geo, dict):
        parts = [geo.get("city", ""), geo.get("country", "")]
        geo_str = f" [{', '.join(p for p in parts if p)}]"

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    msg = (f"{badge} [{severity}] {timestamp} | IP: {ip}{geo_str} | "
           f"{reason or f'{count} events detected'}")

    # Console
    if alerts_cfg.get("console", True):
        print(f"{colour}{msg}{_RESET}")

    # Windows toast notification
    if alerts_cfg.get("toast_notifications", True) and _TOAST and severity == "CRITICAL":
        try:
            _plyer_notify.notify(
                title=f"🔴 CRITICAL ALERT – {ip}",
                message=reason or f"{count} suspicious events detected",
                app_name="Log Analyser",
                timeout=8,
            )
        except Exception:
            pass

    # Email
    email_cfg = alerts_cfg.get("email", {})
    min_sev = email_cfg.get("min_severity", "CRITICAL")
    sev_rank = {"INFO": 0, "WARNING": 1, "CRITICAL": 2}
    if (email_cfg.get("enabled", False)
            and sev_rank.get(severity, 0) >= sev_rank.get(min_sev, 2)):
        _send_email(ip, msg, email_cfg)


def _send_email(ip: str, body: str, email_cfg: dict):
    try:
        mime = MIMEText(body)
        mime["Subject"] = f"[Log Analyser] Alert – {ip}"
        mime["From"]    = email_cfg["sender"]
        mime["To"]      = email_cfg["recipient"]
        with smtplib.SMTP(email_cfg["smtp_host"], email_cfg["smtp_port"]) as s:
            s.starttls()
            s.login(email_cfg["sender"], email_cfg["password"])
            s.send_message(mime)
    except Exception as e:
        print(f"[WARN] Email alert failed: {e}")
