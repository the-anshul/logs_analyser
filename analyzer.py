# analyzer.py
"""
Core threat analysis engine.
Features:
  - Time-window burst detection
  - ML-based anomaly detection (IsolationForest)
  - Multi-rule threat scoring (0–100)
  - Severity categorisation: INFO / WARNING / CRITICAL
"""
from collections import defaultdict
from datetime import datetime, timedelta

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
    _ML_AVAILABLE = True
except ImportError:
    _ML_AVAILABLE = False

from alert_manager import send_alert

# ─── Load config ──────────────────────────────────────────────────────────────
def _load_cfg():
    try:
        import yaml
        with open("config.yaml", "r") as f:
            return yaml.safe_load(f)
    except Exception:
        return {}

# ─── Threat Analysis Engine ───────────────────────────────────────────────────

class ThreatAnalyzer:
    def __init__(self, cfg: dict = None):
        cfg         = cfg or _load_cfg()
        t           = cfg.get("thresholds", {})
        s           = cfg.get("scoring", {})

        self.brute_threshold  = t.get("failed_login_brute_force", 5)
        self.scan_threshold   = t.get("total_attempts_scan", 20)
        self.suspicious_start = t.get("suspicious_hour_start", 0)
        self.suspicious_end   = t.get("suspicious_hour_end", 5)
        self.time_window_sec  = t.get("time_window_seconds", 60)
        self.ml_contamination = t.get("ml_contamination", 0.05)

        self.w_fail     = s.get("failed_login_weight", 10)
        self.w_hour     = s.get("odd_hour_weight", 15)
        self.w_scan     = s.get("scan_weight", 20)
        self.w_intel    = s.get("threat_intel_weight", 40)

        # Per-IP counters
        self.ip_events:     dict[str, list]  = defaultdict(list)  # ip → [timestamps]
        self.ip_failed:     dict[str, int]   = defaultdict(int)
        self.ip_total:      dict[str, int]   = defaultdict(int)
        self.ip_odd_hour:   dict[str, int]   = defaultdict(int)
        self.ip_geo:        dict[str, dict]  = {}
        self.ip_intel:      dict[str, dict]  = {}
        self.ip_events_raw: dict[str, list]  = defaultdict(list)
        self.seen_alerts:   set              = set()

        # Additional event type counters
        self.ip_priv_esc:   dict[str, int] = defaultdict(int)
        self.ip_acct_create:dict[str, int] = defaultdict(int)
        self.ip_lockout:    dict[str, int] = defaultdict(int)

    def ingest(self, parsed: dict, geo: dict = None, intel: dict = None):
        """Feed one parsed log entry into the engine."""
        if not parsed:
            return
        ip    = parsed.get("ip", "unknown")
        event = parsed.get("event", "")
        ts_raw = parsed.get("timestamp", "")

        # Try to parse timestamp
        ts = None
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                ts = datetime.fromisoformat(ts_raw)
                break
            except Exception:
                pass

        self.ip_total[ip] += 1
        if ts:
            self.ip_events[ip].append(ts)

        if event == "failed_login":
            self.ip_failed[ip] += 1
            if ts and self.suspicious_start <= ts.hour < self.suspicious_end:
                self.ip_odd_hour[ip] += 1

        if event == "privilege_escalation":
            self.ip_priv_esc[ip] += 1
        if event == "account_created":
            self.ip_acct_create[ip] += 1
        if event == "account_locked":
            self.ip_lockout[ip] += 1

        if geo:
            self.ip_geo[ip] = geo
        if intel:
            self.ip_intel[ip] = intel

        self.ip_events_raw[ip].append(parsed)

    def _burst_rate(self, ip: str) -> float:
        """Events per minute within the last time_window_sec window."""
        now      = datetime.now()
        cutoff   = now - timedelta(seconds=self.time_window_sec)
        window   = [t for t in self.ip_events[ip] if t >= cutoff]
        return len(window) / (self.time_window_sec / 60) if window else 0.0

    def _threat_score(self, ip: str) -> int:
        """Compute 0–100 threat score for an IP."""
        score = 0
        score += min(self.ip_failed[ip]    * self.w_fail, 30)
        score += min(self.ip_odd_hour[ip]  * self.w_hour, 20)
        score += min(self.ip_total[ip]     * 1, 10)           # raw volume
        score += min(self.ip_priv_esc[ip]  * 20, 20)
        score += min(self.ip_acct_create[ip] * 15, 15)

        if self.ip_total[ip] >= self.scan_threshold:
            score += self.w_scan

        intel = self.ip_intel.get(ip, {})
        if intel.get("abuse_confidence", 0) >= 50:
            score += self.w_intel

        return min(score, 100)

    def _severity(self, score: int) -> str:
        if score >= 70:
            return "CRITICAL"
        if score >= 35:
            return "WARNING"
        return "INFO"

    def _ml_anomalies(self) -> set:
        """Return IPs flagged as anomalous by IsolationForest."""
        if not _ML_AVAILABLE:
            return set()
        ips = list(self.ip_total.keys())
        if len(ips) < 5:
            return set()
        X = np.array([
            [self.ip_failed[ip],
             self.ip_total[ip],
             self.ip_odd_hour[ip],
             len(self.ip_events[ip])]
            for ip in ips
        ], dtype=float)
        clf = IsolationForest(contamination=self.ml_contamination,
                              random_state=42, n_jobs=-1)
        preds = clf.fit_predict(X)
        return {ip for ip, pred in zip(ips, preds) if pred == -1}

    def generate_alerts(self) -> list[dict]:
        """
        Run all rules + ML, deduplicate, send alerts, return alert dicts.
        """
        alerts   = []
        ml_flags = self._ml_anomalies()

        for ip in set(self.ip_total.keys()):
            reasons = []
            score   = self._threat_score(ip)

            if self.ip_failed[ip] >= self.brute_threshold:
                reasons.append(f"{self.ip_failed[ip]} failed logins (brute-force)")

            if self.ip_odd_hour[ip]:
                reasons.append(f"{self.ip_odd_hour[ip]} events at odd hours")

            if self.ip_total[ip] >= self.scan_threshold:
                reasons.append(f"{self.ip_total[ip]} total events (possible scan)")

            if self.ip_priv_esc[ip]:
                reasons.append(f"privilege escalation detected ({self.ip_priv_esc[ip]}x)")

            if self.ip_acct_create[ip]:
                reasons.append(f"account creation event(s) ({self.ip_acct_create[ip]}x)")

            if self.ip_lockout[ip]:
                reasons.append(f"account lockout triggered ({self.ip_lockout[ip]}x)")

            if ip in ml_flags and score < 35:
                reasons.append("ML anomaly detected")
                score = max(score, 35)

            intel = self.ip_intel.get(ip, {})
            if intel.get("abuse_confidence", 0) >= 50:
                reasons.append(
                    f"flagged by threat intel: {intel.get('abuse_confidence')}% confidence"
                )

            if not reasons:
                continue

            severity  = self._severity(score)
            reason_str = "; ".join(reasons)
            geo        = self.ip_geo.get(ip)

            alert = {
                "ip":       ip,
                "severity": severity,
                "score":    score,
                "reason":   reason_str,
                "geo":      geo,
                "intel":    intel,
                "count":    self.ip_total[ip],
            }

            # Deduplicate per-IP per run
            key = (ip, severity)
            if key not in self.seen_alerts:
                self.seen_alerts.add(key)
                send_alert(ip, self.ip_total[ip], severity, reason_str, geo)

            alerts.append(alert)

        alerts.sort(key=lambda a: a["score"], reverse=True)
        return alerts


# ─── Legacy-compatible function (used by CLI) ─────────────────────────────────

def analyze_logs(parsed_logs: list, geo_fn=None, intel_fn=None) -> list[dict]:
    """
    Convenience wrapper: ingest a list of parsed entries, run analysis, return alerts.
    geo_fn(ip) and intel_fn(ip) are optional callables for enrichment.
    """
    engine = ThreatAnalyzer()
    for entry in parsed_logs:
        if not entry:
            continue
        ip    = entry.get("ip", "")
        geo   = geo_fn(ip)   if geo_fn   else None
        intel = intel_fn(ip) if intel_fn else None
        engine.ingest(entry, geo=geo, intel=intel)
    return engine.generate_alerts()
