# dashboard.py  –  PyQt6 Cybersecurity Dashboard
"""
Dark-mode threat monitoring dashboard.
  - Live log file feed with real-time parsing
  - Alert table with severity badges and scores
  - Events-per-minute chart (pyqtgraph)
  - IP statistics panel
  - Export to HTML / JSON / CSV
"""
import sys
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from collections import deque

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QTableWidget, QTableWidgetItem, QTextEdit,
    QFileDialog, QSplitter, QFrame, QHeaderView, QTabWidget,
    QStatusBar, QComboBox, QGroupBox, QProgressBar,
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject, QThread
from PyQt6.QtGui import QColor, QFont, QIcon, QTextCursor

try:
    import pyqtgraph as pg
    _PG = True
except ImportError:
    _PG = False

try:
    import yaml
    def _load_cfg():
        try:
            with open("config.yaml") as f:
                return yaml.safe_load(f) or {}
        except Exception:
            return {}
except ImportError:
    def _load_cfg(): return {}

from parser     import parse_log_line
from analyzer   import ThreatAnalyzer
from geo_lookup import lookup_geo
from threat_intel import lookup_ip
from rules_engine import load_rules, run_rules
from main import save_reports

# ─── Colour palette ───────────────────────────────────────────────────────────
_BG       = "#0f172a"
_BG2      = "#1e293b"
_BG3      = "#273548"
_ACCENT   = "#38bdf8"
_RED      = "#ef4444"
_YELLOW   = "#f59e0b"
_GREEN    = "#22c55e"
_TEXT     = "#e2e8f0"
_MUTED    = "#64748b"
_BORDER   = "#334155"

_SEV_COLOR = {"CRITICAL": _RED, "WARNING": _YELLOW, "INFO": _GREEN}

_STYLE = f"""
QMainWindow, QWidget  {{ background:{_BG}; color:{_TEXT}; font-family:'Segoe UI'; font-size:13px; }}
QTabWidget::pane      {{ border:1px solid {_BORDER}; background:{_BG2}; border-radius:6px; }}
QTabBar::tab          {{ background:{_BG3}; color:{_MUTED}; padding:8px 18px; border-radius:4px 4px 0 0; }}
QTabBar::tab:selected {{ background:{_BG2}; color:{_ACCENT}; font-weight:bold; border-bottom:2px solid {_ACCENT}; }}
QTableWidget          {{ background:{_BG2}; gridline-color:{_BORDER}; border:none; border-radius:6px; }}
QTableWidget::item    {{ padding:4px 8px; }}
QTableWidget::item:selected {{ background:{_BG3}; color:{_ACCENT}; }}
QHeaderView::section  {{ background:{_BG}; color:{_ACCENT}; padding:8px; border:none; font-size:11px; text-transform:uppercase; letter-spacing:1px; }}
QPushButton           {{ background:{_ACCENT}; color:{_BG}; border:none; padding:8px 18px; border-radius:6px; font-weight:bold; }}
QPushButton:hover     {{ background:#7dd3fc; }}
QPushButton:pressed   {{ background:#0ea5e9; }}
QPushButton#danger    {{ background:{_RED}; color:white; }}
QPushButton#secondary {{ background:{_BG3}; color:{_TEXT}; }}
QPushButton#secondary:hover {{ background:{_BORDER}; }}
QTextEdit             {{ background:{_BG2}; color:{_TEXT}; border:1px solid {_BORDER}; border-radius:6px; font-family:Consolas,monospace; font-size:12px; }}
QLabel#title          {{ color:{_ACCENT}; font-size:22px; font-weight:bold; }}
QLabel#subtitle       {{ color:{_MUTED}; font-size:11px; }}
QLabel#stat_num       {{ color:{_ACCENT}; font-size:28px; font-weight:bold; }}
QLabel#stat_lbl       {{ color:{_MUTED}; font-size:11px; }}
QGroupBox             {{ border:1px solid {_BORDER}; border-radius:8px; margin-top:12px; padding:8px; color:{_MUTED}; font-size:11px; }}
QGroupBox::title      {{ subcontrol-origin:margin; left:10px; color:{_MUTED}; }}
QScrollBar:vertical   {{ background:{_BG2}; width:8px; border-radius:4px; }}
QScrollBar::handle:vertical {{ background:{_BORDER}; border-radius:4px; min-height:20px; }}
QStatusBar            {{ background:{_BG2}; color:{_MUTED}; border-top:1px solid {_BORDER}; }}
QProgressBar          {{ background:{_BG2}; border:1px solid {_BORDER}; border-radius:4px; height:8px; text-align:center; }}
QProgressBar::chunk   {{ background:{_ACCENT}; border-radius:4px; }}
"""

# ─── Worker thread ─────────────────────────────────────────────────────────────

class LogSignals(QObject):
    new_line    = pyqtSignal(str)
    new_alert   = pyqtSignal(dict)
    new_finding = pyqtSignal(dict)
    done        = pyqtSignal(int)          # total lines parsed
    progress    = pyqtSignal(int)          # 0–100


class LogWorker(QThread):
    def __init__(self, file_path: str, cfg: dict, parent=None):
        super().__init__(parent)
        self.file_path = file_path
        self.cfg       = cfg
        self.signals   = LogSignals()
        self._stop     = False

    def stop(self):
        self._stop = True

    def run(self):
        engine = ThreatAnalyzer(self.cfg)
        load_rules()
        parsed_batch = []
        total = 0
        file_size = os.path.getsize(self.file_path)
        bytes_read = 0

        with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for raw in f:
                if self._stop:
                    break

                bytes_read += len(raw.encode("utf-8", errors="ignore"))
                raw = raw.strip()
                if not raw:
                    continue

                self.signals.new_line.emit(raw[:300])

                entry = parse_log_line(raw)
                if not entry:
                    continue

                ip    = entry.get("ip","")
                geo   = lookup_geo(ip)
                intel = {}  # skip live TI to keep UI responsive

                engine.ingest(entry, geo=geo, intel=intel)
                parsed_batch.append(entry)
                total += 1

                # Emit progress
                if file_size > 0:
                    pct = min(int(bytes_read / file_size * 100), 99)
                    self.signals.progress.emit(pct)

            # Final analysis pass
            alerts = engine.generate_alerts()
            for a in alerts:
                self.signals.new_alert.emit(a)

            findings = run_rules(parsed_batch)
            for f in findings:
                self.signals.new_finding.emit(f)

        self.signals.progress.emit(100)
        self.signals.done.emit(total)


# ─── Stat card widget ──────────────────────────────────────────────────────────

class StatCard(QFrame):
    def __init__(self, label: str, value: str = "0", color: str = _ACCENT):
        super().__init__()
        self.setStyleSheet(f"background:{_BG2};border-radius:8px;padding:4px;")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        self.num = QLabel(value)
        self.num.setObjectName("stat_num")
        self.num.setStyleSheet(f"color:{color};font-size:28px;font-weight:bold;")
        self.lbl = QLabel(label.upper())
        self.lbl.setObjectName("stat_lbl")
        lay.addWidget(self.num)
        lay.addWidget(self.lbl)

    def set_value(self, v): self.num.setText(str(v))


# ─── Main window ──────────────────────────────────────────────────────────────

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.cfg      = _load_cfg()
        self.worker   = None
        self._events_history = deque(maxlen=60)  # last 60 seconds
        self._alerts  = []
        self._findings= []
        self._epm_data= [0] * 60  # events per minute ring buffer

        self.setWindowTitle("🔒 Log Analyser — Threat Detection Dashboard")
        self.resize(1400, 850)
        self.setStyleSheet(_STYLE)

        self._build_ui()

        # Refresh timer for chart
        self._chart_timer = QTimer(self)
        self._chart_timer.timeout.connect(self._tick_epm)
        self._chart_timer.start(1000)

    # ── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        t = QLabel("🔒 THREAT DETECTION DASHBOARD")
        t.setObjectName("title")
        s = QLabel("Real-time log analysis  ·  ML anomaly detection  ·  Threat intelligence")
        s.setObjectName("subtitle")
        title_col.addWidget(t)
        title_col.addWidget(s)
        hdr.addLayout(title_col)
        hdr.addStretch()

        self.btn_open = QPushButton("📂  Open Log File")
        self.btn_open.clicked.connect(self.open_file)
        self.btn_stop = QPushButton("⏹  Stop")
        self.btn_stop.setObjectName("danger")
        self.btn_stop.clicked.connect(self.stop_analysis)
        self.btn_stop.setEnabled(False)
        self.btn_export = QPushButton("📄  Export Report")
        self.btn_export.setObjectName("secondary")
        self.btn_export.clicked.connect(self.export_report)

        hdr.addWidget(self.btn_open)
        hdr.addWidget(self.btn_stop)
        hdr.addWidget(self.btn_export)
        root.addLayout(hdr)

        # Progress
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        # Stat cards
        stats_row = QHBoxLayout()
        self.card_total   = StatCard("Total Events",    "0", _ACCENT)
        self.card_crit    = StatCard("Critical",        "0", _RED)
        self.card_warn    = StatCard("Warning",         "0", _YELLOW)
        self.card_ips     = StatCard("Unique IPs",      "0", _GREEN)
        for c in [self.card_total, self.card_crit, self.card_warn, self.card_ips]:
            stats_row.addWidget(c)
        root.addLayout(stats_row)

        # Main split: left (log feed + chart) | right (alerts + rules)
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # ── Left pane ────────────────────────────────────────────────────────
        left = QWidget()
        left_lay = QVBoxLayout(left)
        left_lay.setContentsMargins(0, 0, 4, 0)

        # Chart
        if _PG:
            pg.setConfigOption("background", _BG2)
            pg.setConfigOption("foreground", _MUTED)
            self.chart = pg.PlotWidget(title="Events per Second")
            self.chart.setMaximumHeight(180)
            self.chart.setYRange(0, 10)
            self.chart.getAxis("bottom").setLabel("← seconds ago")
            self.chart.showGrid(x=False, y=True, alpha=0.2)
            self._plot_curve = self.chart.plot(
                list(range(60)), self._epm_data,
                pen=pg.mkPen(color=_ACCENT, width=2),
                fillLevel=0,
                brush=pg.mkBrush(color=(56, 189, 248, 40)),
            )
            left_lay.addWidget(self.chart)

        # Live log feed
        grp_log = QGroupBox("Live Log Feed")
        grp_log_lay = QVBoxLayout(grp_log)
        self.log_feed = QTextEdit()
        self.log_feed.setReadOnly(True)
        self.log_feed.setMaximumBlockCount(3000)
        grp_log_lay.addWidget(self.log_feed)
        left_lay.addWidget(grp_log)

        splitter.addWidget(left)

        # ── Right pane ───────────────────────────────────────────────────────
        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(4, 0, 0, 0)

        tabs = QTabWidget()

        # Alerts tab
        alert_tab = QWidget()
        atab_lay = QVBoxLayout(alert_tab)
        self.alert_table = self._make_table(
            ["Severity", "Score", "IP Address", "Geo", "Reason"]
        )
        atab_lay.addWidget(self.alert_table)
        tabs.addTab(alert_tab, "🚨  Alerts")

        # Rule findings tab
        rule_tab = QWidget()
        rtab_lay = QVBoxLayout(rule_tab)
        self.rule_table = self._make_table(
            ["Rule ID", "Title", "Level", "Source IP", "MITRE Tags"]
        )
        rtab_lay.addWidget(self.rule_table)
        tabs.addTab(rule_tab, "📋  Rule Findings")

        right_lay.addWidget(tabs)
        splitter.addWidget(right)
        splitter.setSizes([600, 800])

        root.addWidget(splitter)

        # Status bar
        self.status = QStatusBar()
        self.setStatusBar(self.status)
        self.status.showMessage("Ready. Open a log file to begin analysis.")

    def _make_table(self, headers: list) -> QTableWidget:
        t = QTableWidget(0, len(headers))
        t.setHorizontalHeaderLabels(headers)
        t.horizontalHeader().setStretchLastSection(True)
        t.verticalHeader().setVisible(False)
        t.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t.setAlternatingRowColors(False)
        return t

    # ── Actions ──────────────────────────────────────────────────────────────

    def open_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Log File", "",
            "Log Files (*.log *.txt *.evtx);;All Files (*)"
        )
        if not path:
            return
        self.start_analysis(path)

    def start_analysis(self, path: str):
        if self.worker and self.worker.isRunning():
            self.stop_analysis()
            time.sleep(0.2)

        # Reset UI
        self.alert_table.setRowCount(0)
        self.rule_table.setRowCount(0)
        self.log_feed.clear()
        self._alerts.clear()
        self._findings.clear()
        self._epm_data = [0] * 60
        self.card_total.set_value(0)
        self.card_crit.set_value(0)
        self.card_warn.set_value(0)
        self.card_ips.set_value(0)
        self._total_events = 0
        self._unique_ips   = set()

        self.progress.setValue(0)
        self.progress.setVisible(True)
        self.btn_stop.setEnabled(True)
        self.btn_open.setEnabled(False)
        self.status.showMessage(f"Analysing: {path}")

        self.worker = LogWorker(path, self.cfg, self)
        self.worker.signals.new_line.connect(self._on_line)
        self.worker.signals.new_alert.connect(self._on_alert)
        self.worker.signals.new_finding.connect(self._on_finding)
        self.worker.signals.done.connect(self._on_done)
        self.worker.signals.progress.connect(self.progress.setValue)
        self.worker.start()

    def stop_analysis(self):
        if self.worker:
            self.worker.stop()
        self.btn_stop.setEnabled(False)
        self.btn_open.setEnabled(True)

    def export_report(self):
        if not self._alerts and not self._findings:
            self.status.showMessage("No data to export yet.")
            return
        save_reports(self._alerts, self._findings, self.cfg)
        self.status.showMessage("✅ Report exported to reports/ folder.")

    # ── Slots ─────────────────────────────────────────────────────────────────

    def _on_line(self, line: str):
        self._total_events += 1
        self._events_history.append(time.time())

        # Extract IP to count unique
        import re
        m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', line)
        if m:
            self._unique_ips.add(m.group(1))

        # Coloured log feed
        colour = "#ef4444" if any(k in line.lower() for k in ("failed","error","invalid","attack")) \
                 else "#f59e0b" if any(k in line.lower() for k in ("warn","disconnect")) \
                 else _TEXT
        self.log_feed.append(
            f'<span style="color:{_MUTED};font-size:10px">{datetime.now().strftime("%H:%M:%S")}</span> '
            f'<span style="color:{colour}">{line[:280]}</span>'
        )
        # Auto-scroll
        self.log_feed.moveCursor(QTextCursor.MoveOperation.End)

        self.card_total.set_value(f"{self._total_events:,}")
        self.card_ips.set_value(len(self._unique_ips))

    def _on_alert(self, alert: dict):
        self._alerts.append(alert)
        sev   = alert.get("severity", "INFO")
        score = alert.get("score", 0)
        ip    = alert.get("ip", "—")
        geo   = alert.get("geo") or {}
        geo_s = f"{geo.get('city','')}, {geo.get('country','')}" if geo else "—"
        reason= alert.get("reason", "—")
        color = _SEV_COLOR.get(sev, _TEXT)

        row = self.alert_table.rowCount()
        self.alert_table.insertRow(row)

        sev_item = QTableWidgetItem(sev)
        sev_item.setForeground(QColor(color))
        sev_item.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))

        score_item = QTableWidgetItem(str(score))
        score_item.setForeground(QColor(color))
        score_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

        self.alert_table.setItem(row, 0, sev_item)
        self.alert_table.setItem(row, 1, score_item)
        self.alert_table.setItem(row, 2, QTableWidgetItem(ip))
        self.alert_table.setItem(row, 3, QTableWidgetItem(geo_s))
        self.alert_table.setItem(row, 4, QTableWidgetItem(reason[:80]))

        self.alert_table.sortItems(1, Qt.SortOrder.DescendingOrder)

        crit = sum(1 for a in self._alerts if a.get("severity") == "CRITICAL")
        warn = sum(1 for a in self._alerts if a.get("severity") == "WARNING")
        self.card_crit.set_value(crit)
        self.card_warn.set_value(warn)

    def _on_finding(self, finding: dict):
        self._findings.append(finding)
        sev   = finding.get("severity", "INFO")
        color = _SEV_COLOR.get(sev, _TEXT)
        entry = finding.get("entry", {})

        row = self.rule_table.rowCount()
        self.rule_table.insertRow(row)

        sev_item = QTableWidgetItem(sev)
        sev_item.setForeground(QColor(color))

        self.rule_table.setItem(row, 0, QTableWidgetItem(finding.get("rule_id","—")))
        self.rule_table.setItem(row, 1, QTableWidgetItem(finding.get("title","—")))
        self.rule_table.setItem(row, 2, sev_item)
        self.rule_table.setItem(row, 3, QTableWidgetItem(entry.get("ip","—")))
        self.rule_table.setItem(row, 4, QTableWidgetItem(", ".join(finding.get("tags",[]))))

    def _on_done(self, total: int):
        self.progress.setVisible(False)
        self.btn_stop.setEnabled(False)
        self.btn_open.setEnabled(True)
        self.status.showMessage(
            f"✅ Analysis complete — {total:,} entries parsed  |  "
            f"{len(self._alerts)} alerts  |  {len(self._findings)} rule matches"
        )

    def _tick_epm(self):
        """Called every second: update events-per-minute chart."""
        now = time.time()
        # Count events in last 1 second
        recent = sum(1 for t in self._events_history if now - t <= 1.0)
        self._epm_data = self._epm_data[1:] + [recent]

        if _PG:
            self._plot_curve.setData(list(range(60)), self._epm_data)
            ymax = max(max(self._epm_data), 5)
            self.chart.setYRange(0, ymax * 1.2)


# ─── Entry point ──────────────────────────────────────────────────────────────

def launch():
    app = QApplication.instance() or QApplication(sys.argv)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    launch()
