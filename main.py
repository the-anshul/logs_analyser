# main.py  –  Log Analyser CLI (Modernized)
"""
Command-line interface for the Log Analyser.
Supports:
  - Text .log files (from start or real-time tail)
  - Windows .evtx binary files
  - Live Windows Event Log monitoring
Enriches results with geolocation and threat intelligence.
Outputs severity-coloured console alerts + HTML / JSON / CSV reports.
"""
import os
import sys
import csv
import json
import re
from datetime import datetime
from pathlib import Path

# ── Bootstrap (install missing packages) ──────────────────────────────────────
import requirements_check
requirements_check.check_requirements()

# ── Safe imports after bootstrap ──────────────────────────────────────────────
try:
    import yaml
except ImportError:
    yaml = None  # graceful degradation

from log_collector import read_log_file, read_evtx, monitor_event_log, list_event_channels
from parser        import parse_log_line
from analyzer      import ThreatAnalyzer
from geo_lookup    import lookup_geo
from threat_intel  import lookup_ip
from rules_engine  import load_rules, run_rules
from blocklist     import is_blocked

# ── Config helper ──────────────────────────────────────────────────────────────
def load_config() -> dict:
    if yaml is None:
        return {}
    try:
        with open("config.yaml") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


# ── UI helpers ────────────────────────────────────────────────────────────────
def _banner():
    print("""
╔══════════════════════════════════════════════════════════════╗
║             🔒  LOG ANALYSER — THREAT DETECTION  🔒         ║
║         Brute-Force · ML Anomaly · Threat Intel · Geo       ║
╚══════════════════════════════════════════════════════════════╝
""")


def choose_mode() -> str:
    print("Choose log source:")
    print("  [1] Text log file (.log / .txt)")
    print("  [2] Windows Event Log file (.evtx)")
    print("  [3] Live Windows Event Viewer (real-time)")
    print("  [4] Open GUI Dashboard")
    return input("\n> ").strip()


def choose_event_channel() -> str:
    channels = list_event_channels()
    print("\nAvailable Event Viewer channels:")
    for i, ch in enumerate(channels, 1):
        print(f"  {i}. {ch}")
    while True:
        choice = input("\nEnter channel number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(channels):
            return channels[int(choice) - 1]
        print("Invalid choice, try again.")


# ── Report generator ──────────────────────────────────────────────────────────
def save_reports(alerts: list[dict], rule_findings: list[dict], cfg: dict):
    """Write HTML, JSON, and CSV reports to the reports/ directory."""
    out_dir = Path(cfg.get("reporting", {}).get("output_dir", "reports"))
    out_dir.mkdir(exist_ok=True)
    formats = cfg.get("reporting", {}).get("formats", ["csv", "json", "html"])
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")

    if "csv" in formats:
        path = out_dir / f"report_{ts}.csv"
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["ip", "severity", "score", "reason", "geo", "intel"])
            w.writeheader()
            for a in alerts:
                row = {k: a.get(k, "") for k in w.fieldnames}
                if isinstance(row["geo"], dict):
                    row["geo"] = f"{row['geo'].get('city','')}, {row['geo'].get('country','')}"
                if isinstance(row["intel"], dict):
                    row["intel"] = f"confidence={row['intel'].get('abuse_confidence','N/A')}"
                w.writerow(row)
        print(f"  📄 CSV  → {path}")

    if "json" in formats:
        path = out_dir / f"report_{ts}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump({
                "generated": datetime.now().isoformat(),
                "alerts":    alerts,
                "rule_findings": rule_findings,
            }, f, indent=2, default=str)
        print(f"  📄 JSON → {path}")

    if "html" in formats:
        path = out_dir / f"report_{ts}.html"
        _write_html_report(alerts, rule_findings, path)
        print(f"  📄 HTML → {path}")

    return out_dir


def _sev_color(sev: str) -> str:
    return {"CRITICAL": "#ef4444", "WARNING": "#f59e0b", "INFO": "#22c55e"}.get(sev, "#94a3b8")


def _write_html_report(alerts, rule_findings, path: Path):
    rows = ""
    for a in alerts:
        geo  = a.get("geo") or {}
        geo_s = f"{geo.get('city','')}, {geo.get('country','')}" if geo else "—"
        intel = a.get("intel") or {}
        intel_s = f"{intel.get('abuse_confidence','N/A')}% confidence" if intel else "—"
        sev  = a.get("severity","INFO")
        col  = _sev_color(sev)
        rows += f"""
        <tr>
          <td style="font-weight:bold">{a.get('ip','—')}</td>
          <td><span style="color:{col};font-weight:bold">{sev}</span></td>
          <td style="color:{col};font-weight:bold;text-align:center">{a.get('score',0)}</td>
          <td>{a.get('reason','—')}</td>
          <td>{geo_s}</td>
          <td>{intel_s}</td>
        </tr>"""

    rule_rows = ""
    for f in rule_findings[:50]:
        sev = f.get("severity", "INFO")
        col = _sev_color(sev)
        rule_rows += f"""
        <tr>
          <td>{f.get('rule_id','—')}</td>
          <td>{f.get('title','—')}</td>
          <td><span style="color:{col}">{sev}</span></td>
          <td>{f.get('entry',{}).get('ip','—')}</td>
          <td>{', '.join(f.get('tags',[]))}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Log Analyser Report — {datetime.now().strftime('%Y-%m-%d %H:%M')}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0f172a;color:#e2e8f0;font-family:'Segoe UI',sans-serif;padding:2rem}}
  h1{{color:#38bdf8;margin-bottom:.25rem}}
  h2{{color:#94a3b8;margin:2rem 0 1rem}}
  .meta{{color:#64748b;font-size:.85rem;margin-bottom:2rem}}
  table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:8px;overflow:hidden}}
  th{{background:#0f172a;color:#38bdf8;padding:.75rem 1rem;text-align:left;font-size:.8rem;text-transform:uppercase;letter-spacing:.05em}}
  td{{padding:.7rem 1rem;border-bottom:1px solid #334155;font-size:.88rem}}
  tr:last-child td{{border-bottom:none}}
  tr:hover td{{background:#27374d}}
  .badge{{display:inline-block;padding:.2rem .6rem;border-radius:9999px;font-size:.75rem;font-weight:700}}
  .summary-bar{{display:flex;gap:1.5rem;margin-bottom:2rem}}
  .stat{{background:#1e293b;border-radius:8px;padding:1rem 1.5rem;flex:1;text-align:center}}
  .stat .num{{font-size:2rem;font-weight:bold;color:#38bdf8}}
  .stat .lbl{{color:#64748b;font-size:.8rem;margin-top:.25rem}}
</style>
</head>
<body>
<h1>🔒 Log Analyser — Threat Report</h1>
<p class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; Alerts: {len(alerts)} &nbsp;|&nbsp; Rule matches: {len(rule_findings)}</p>

<div class="summary-bar">
  <div class="stat"><div class="num" style="color:#ef4444">{sum(1 for a in alerts if a.get('severity')=='CRITICAL')}</div><div class="lbl">CRITICAL</div></div>
  <div class="stat"><div class="num" style="color:#f59e0b">{sum(1 for a in alerts if a.get('severity')=='WARNING')}</div><div class="lbl">WARNING</div></div>
  <div class="stat"><div class="num" style="color:#22c55e">{sum(1 for a in alerts if a.get('severity')=='INFO')}</div><div class="lbl">INFO</div></div>
  <div class="stat"><div class="num">{len(alerts)}</div><div class="lbl">TOTAL ALERTS</div></div>
</div>

<h2>Threat Alerts (by Severity Score)</h2>
<table>
<thead><tr><th>IP Address</th><th>Severity</th><th>Score</th><th>Reason</th><th>Geo</th><th>Threat Intel</th></tr></thead>
<tbody>{rows if rows else '<tr><td colspan="6" style="text-align:center;color:#64748b">No alerts detected.</td></tr>'}</tbody>
</table>

<h2>Detection Rule Findings</h2>
<table>
<thead><tr><th>Rule ID</th><th>Title</th><th>Level</th><th>Source IP</th><th>MITRE Tags</th></tr></thead>
<tbody>{rule_rows if rule_rows else '<tr><td colspan="5" style="text-align:center;color:#64748b">No rule matches.</td></tr>'}</tbody>
</table>
</body>
</html>"""
    path.write_text(html, encoding="utf-8")


# ── Core pipeline ─────────────────────────────────────────────────────────────
def run_analysis(log_lines, cfg: dict):
    """Parse → enrich → analyse → rules → report."""
    max_lines = cfg.get("parsing", {}).get("max_lines", 500_000)
    engine    = ThreatAnalyzer(cfg)

    load_rules()  # load YAML rules once
    parsed_batch = []
    count = 0
    print("  Parsing logs…", end="", flush=True)

    for raw in log_lines:
        entry = parse_log_line(raw)
        if not entry:
            continue

        ip  = entry.get("ip", "")
        geo = lookup_geo(ip)
        intel = lookup_ip(ip) if cfg.get("threat_intel", {}).get("enabled") else {}

        engine.ingest(entry, geo=geo, intel=intel)
        parsed_batch.append(entry)
        count += 1
        if count % 10_000 == 0:
            print(f"\r  Parsed {count:,} entries…", end="", flush=True)
        if count >= max_lines:
            print(f"\n  [WARN] Reached max_lines cap ({max_lines:,}). Truncating.")
            break

    print(f"\r  ✅ Parsed {count:,} log entries.          ")

    alerts = engine.generate_alerts()
    rule_findings = run_rules(parsed_batch)

    # Print summary
    crit = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    warn = sum(1 for a in alerts if a["severity"] == "WARNING")
    info = sum(1 for a in alerts if a["severity"] == "INFO")
    print(f"\n  🔴 CRITICAL: {crit}  🟡 WARNING: {warn}  🟢 INFO: {info}")
    if rule_findings:
        print(f"  📋 Rule engine matched {len(rule_findings)} event(s).")

    if alerts:
        print("\n  Top threats (by score):")
        for a in alerts[:10]:
            geo = a.get("geo") or {}
            loc = f" [{geo.get('country','')}]" if geo else ""
            print(f"    [{a['severity']:8}] score={a['score']:3}  {a['ip']:18}{loc}  {a['reason'][:60]}")

    return alerts, rule_findings


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    _banner()
    cfg  = load_config()
    mode = choose_mode()

    if mode == "4":
        try:
            import dashboard
            dashboard.launch()
        except ImportError as e:
            print(f"[ERROR] Cannot open dashboard: {e}")
            print("Try: pip install PyQt6 pyqtgraph")
        return

    log_lines = []

    if mode == "1":
        path = input("Enter path to log file: ").strip().strip('"')
        if not os.path.isfile(path):
            print("[ERROR] File not found.")
            return
        print(f"\n  📂 Reading: {path}")
        log_lines = read_log_file(path, max_lines=cfg.get("parsing", {}).get("max_lines", 500_000))

    elif mode == "2":
        path = input("Enter path to .evtx file: ").strip().strip('"')
        if not os.path.isfile(path):
            print("[ERROR] File not found.")
            return
        print(f"\n  📂 Reading: {path}")
        log_lines = read_evtx(path)

    elif mode == "3":
        channel = choose_event_channel()
        print(f"\n  👁 Monitoring channel: {channel}  (Ctrl+C to stop)\n")
        try:
            log_lines = monitor_event_log(channel)
            for raw in log_lines:
                entry = parse_log_line(raw)
                if not entry:
                    continue
                ip  = entry.get("ip", "")
                geo = lookup_geo(ip)
                intel = lookup_ip(ip) if cfg.get("threat_intel", {}).get("enabled") else {}
                engine = ThreatAnalyzer(cfg)
                engine.ingest(entry, geo=geo, intel=intel)
                engine.generate_alerts()
        except KeyboardInterrupt:
            print("\n[INFO] Monitoring stopped.")
        return

    else:
        print("[ERROR] Invalid choice.")
        return

    print()
    alerts, rule_findings = run_analysis(log_lines, cfg)

    print("\n  📝 Saving reports…")
    out_dir = save_reports(alerts, rule_findings, cfg)
    print(f"\n  ✅ Done. Reports saved to: {out_dir.resolve()}\n")


if __name__ == "__main__":
    main()
