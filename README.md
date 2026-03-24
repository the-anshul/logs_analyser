# 🔒 Log Analyser — Advanced Threat Detection Platform

A modern, ML-powered log analysis and threat detection system built to identify and neutralize modern cyber threats. Transitioned from a basic CLI script to a production-ready security tool.

## 🚀 Key Features

- **🤖 ML Anomaly Detection:** Uses `scikit-learn` IsolationForest to find "unknown unknowns" (behavior-based detection).
- **🌐 Threat Intelligence:** Real-time IP reputation checks via **AbuseIPDB** API.
- **📍 IP Geolocation:** Pinpoint attacker origins using offline GeoIP2/MaxMind and online fallbacks.
- **📋 SIGMA-Style Rules:** YAML-driven detection engine for Brute Force, Privilege Escalation, and more.
- **🖥️ Cyber Dashboard:** Premium **PyQt6 dark-mode GUI** with live log feeds and real-time activity charts.
- **🚨 Modern Alerting:** Severity-aware notifications (CRITICAL/WARNING/INFO) with Windows toast and email support.
- **📄 Rich Reporting:** Multi-format exports (HTML, JSON, CSV) with security scoring and MITRE ATT&CK tags.

---

## 🛠️ Installation

1. **Clone/Download** the repository.
2. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Download GeoIP DB (Optional):**
   Place `GeoLite2-City.mmdb` in the root folder for offline geolocation.

---

## 🚦 How to Run

### 1. The Dashboard (Graphical Mode)
The most powerful way to monitor logs in real-time with charts and badges.
```bash
python dashboard.py
```

### 2. The CLI (Interactive Mode)
Best for automated parsing and bulk file analysis.
```bash
python main.py
```
*Follow the on-screen prompts to choose your log source (Text, .evtx, or Live).*

---

## ⚙️ Configuration

Edit `config.yaml` to customize your security posture:
- **API Keys:** Add your AbuseIPDB key to enable threat intelligence.
- **Thresholds:** Adjust brute-force counts and ML contamination ratios.
- **Alerting:** Configure SMTP for automated email alerts on CRITICAL events.

---

## 📁 Project Structure

- `main.py`: Core CLI entry point.
- `dashboard.py`: PyQt6 GUI implementation.
- `analyzer.py`: ML and scoring logic.
- `parser.py`: Multi-format log parsing (Linux, Windows, Web).
- `rules/`: Directory for YAML detection rules.
- `reports/`: Storage for generated threat reports.

---

## 🛡️ Credits
Modernized with ❤️ by **Antigravity** (Google DeepMind).
