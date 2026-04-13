"""
Ransomware Detection and Prevention System
main.py - PyQt5 GUI Dashboard (Dark Theme)
Educational purposes only.
"""

import sys
import os
import csv
import sqlite3
from datetime import datetime

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QFileDialog, QTableWidget, QTableWidgetItem,
    QTabWidget, QTextEdit, QProgressBar, QFrame, QSplitter,
    QHeaderView, QMessageBox, QSystemTrayIcon, QMenu, QAction,
    QGroupBox, QGridLayout, QDialog
)
from PyQt5.QtCore import Qt, QTimer, QThread, pyqtSignal, QSize
from PyQt5.QtGui import QFont, QColor, QIcon, QPalette, QBrush

import matplotlib
matplotlib.use("Qt5Agg")
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
import matplotlib.pyplot as plt

from monitor import FileMonitorThread
from process_guard import ProcessGuardThread
from backup import BackupManager
from detector import ThreatDetector
from ml_model import AnomalyDetector


# ─── Dark Palette ────────────────────────────────────────────────────────────
DARK_BG      = "#0D1117"
PANEL_BG     = "#161B22"
BORDER       = "#30363D"
ACCENT_CYAN  = "#58A6FF"
ACCENT_GREEN = "#3FB950"
ACCENT_RED   = "#F85149"
ACCENT_AMBER = "#D29922"
TEXT_PRIMARY = "#E6EDF3"
TEXT_MUTED   = "#8B949E"


STYLESHEET = f"""
QMainWindow, QWidget {{
    background-color: {DARK_BG};
    color: {TEXT_PRIMARY};
    font-family: 'Courier New', monospace;
}}
QGroupBox {{
    border: 1px solid {BORDER};
    border-radius: 6px;
    margin-top: 10px;
    padding-top: 10px;
    font-weight: bold;
    color: {ACCENT_CYAN};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    color: {ACCENT_CYAN};
}}
QPushButton {{
    background-color: {PANEL_BG};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER};
    border-radius: 4px;
    padding: 8px 16px;
    font-family: 'Courier New', monospace;
    font-size: 12px;
}}
QPushButton:hover {{ border-color: {ACCENT_CYAN}; color: {ACCENT_CYAN}; }}
QPushButton#startBtn {{
    background-color: #1a3a1a;
    border-color: {ACCENT_GREEN};
    color: {ACCENT_GREEN};
    font-weight: bold;
}}
QPushButton#startBtn:hover {{ background-color: #2a4a2a; }}
QPushButton#stopBtn {{
    background-color: #3a1a1a;
    border-color: {ACCENT_RED};
    color: {ACCENT_RED};
    font-weight: bold;
}}
QPushButton#stopBtn:hover {{ background-color: #4a2a2a; }}
QTableWidget {{
    background-color: {PANEL_BG};
    border: 1px solid {BORDER};
    gridline-color: {BORDER};
    color: {TEXT_PRIMARY};
    font-size: 11px;
}}
QTableWidget::item:selected {{ background-color: #1f4068; }}
QHeaderView::section {{
    background-color: {DARK_BG};
    color: {ACCENT_CYAN};
    border: 1px solid {BORDER};
    padding: 4px;
    font-size: 11px;
    font-weight: bold;
}}
QTabWidget::pane {{ border: 1px solid {BORDER}; background: {PANEL_BG}; }}
QTabBar::tab {{
    background: {DARK_BG};
    color: {TEXT_MUTED};
    padding: 8px 20px;
    border: 1px solid {BORDER};
    border-bottom: none;
}}
QTabBar::tab:selected {{ background: {PANEL_BG}; color: {ACCENT_CYAN}; }}
QTextEdit {{
    background-color: {PANEL_BG};
    border: 1px solid {BORDER};
    color: {TEXT_PRIMARY};
    font-family: 'Courier New', monospace;
    font-size: 11px;
}}
QScrollBar:vertical {{
    background: {DARK_BG};
    width: 8px;
}}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 4px; }}
QLabel#titleLabel {{
    color: {ACCENT_CYAN};
    font-size: 18px;
    font-weight: bold;
    letter-spacing: 2px;
}}
QLabel#statusLabel {{
    font-size: 11px;
    color: {TEXT_MUTED};
}}
QProgressBar {{
    background-color: {DARK_BG};
    border: 1px solid {BORDER};
    border-radius: 3px;
    text-align: center;
    color: {TEXT_PRIMARY};
    font-size: 10px;
}}
QProgressBar::chunk {{ background-color: {ACCENT_CYAN}; border-radius: 3px; }}
"""


# ─── Threat Alert Dialog ──────────────────────────────────────────────────────
class AlertDialog(QDialog):
    def __init__(self, title, message, level, parent=None):
        super().__init__(parent)
        self.setWindowTitle("⚠ THREAT DETECTED")
        self.setFixedSize(480, 220)
        self.setStyleSheet(STYLESHEET)

        color = {
            "LOW":    ACCENT_AMBER,
            "MEDIUM": "#FF8C00",
            "HIGH":   ACCENT_RED,
        }.get(level, ACCENT_RED)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        lbl_title = QLabel(f"[{level}] {title}")
        lbl_title.setStyleSheet(f"color: {color}; font-size: 15px; font-weight: bold;")
        layout.addWidget(lbl_title)

        lbl_msg = QLabel(message)
        lbl_msg.setWordWrap(True)
        lbl_msg.setStyleSheet(f"color: {TEXT_PRIMARY}; font-size: 12px;")
        layout.addWidget(lbl_msg)

        ts = QLabel(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        ts.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 10px;")
        layout.addWidget(ts)

        btn = QPushButton("ACKNOWLEDGE")
        btn.clicked.connect(self.accept)
        btn.setStyleSheet(f"border-color:{color}; color:{color};")
        layout.addWidget(btn)


# ─── Matplotlib Chart Widget ──────────────────────────────────────────────────
class FileActivityChart(FigureCanvas):
    def __init__(self, parent=None):
        self.fig = Figure(figsize=(5, 2.5), facecolor=PANEL_BG)
        self.ax  = self.fig.add_subplot(111)
        super().__init__(self.fig)
        self.setParent(parent)
        self._data   = []          # (timestamp, event_count)
        self._counts = []
        self._times  = []
        self._style()

    def _style(self):
        self.ax.set_facecolor(PANEL_BG)
        self.ax.tick_params(colors=TEXT_MUTED, labelsize=8)
        for spine in self.ax.spines.values():
            spine.set_edgecolor(BORDER)
        self.ax.set_title("File Event Rate", color=ACCENT_CYAN, fontsize=10)
        self.ax.set_xlabel("Time", color=TEXT_MUTED, fontsize=8)
        self.ax.set_ylabel("Events/sec", color=TEXT_MUTED, fontsize=8)
        self.fig.tight_layout()

    def push(self, count: int):
        """Add a new event count sample."""
        self._counts.append(count)
        self._times.append(datetime.now().strftime("%H:%M:%S"))
        # Keep last 30 samples
        if len(self._counts) > 30:
            self._counts.pop(0)
            self._times.pop(0)
        self._redraw()

    def _redraw(self):
        self.ax.clear()
        self._style()
        xs = range(len(self._counts))
        self.ax.fill_between(xs, self._counts, alpha=0.3, color=ACCENT_CYAN)
        self.ax.plot(xs, self._counts, color=ACCENT_CYAN, linewidth=1.5)

        # Colour spikes red
        threshold = 5
        for i, c in enumerate(self._counts):
            if c >= threshold:
                self.ax.axvline(x=i, color=ACCENT_RED, alpha=0.3, linewidth=1)

        step = max(1, len(self._times) // 6)
        self.ax.set_xticks(list(range(0, len(self._times), step)))
        self.ax.set_xticklabels(
            self._times[::step], rotation=30, ha="right", fontsize=7, color=TEXT_MUTED
        )
        self.draw()


# ─── Stat Card ───────────────────────────────────────────────────────────────
class StatCard(QFrame):
    def __init__(self, title, value="0", color=ACCENT_CYAN, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.Box)
        self.setStyleSheet(
            f"QFrame {{ border: 1px solid {color}; border-radius: 6px;"
            f"background: {PANEL_BG}; padding: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setSpacing(4)

        self.val_lbl = QLabel(value)
        self.val_lbl.setStyleSheet(f"color:{color}; font-size:26px; font-weight:bold; border:none;")
        self.val_lbl.setAlignment(Qt.AlignCenter)

        self.title_lbl = QLabel(title)
        self.title_lbl.setStyleSheet(f"color:{TEXT_MUTED}; font-size:10px; border:none;")
        self.title_lbl.setAlignment(Qt.AlignCenter)

        layout.addWidget(self.val_lbl)
        layout.addWidget(self.title_lbl)

    def update_value(self, val):
        self.val_lbl.setText(str(val))


# ─── Main Window ─────────────────────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("RANSOMWARE DETECTION & PREVENTION SYSTEM")
        self.resize(1280, 820)

        # Core components
        self.backup_mgr    = BackupManager()
        self.detector      = ThreatDetector()
        self.anomaly_model = AnomalyDetector()

        # Monitoring threads
        self.file_monitor_thread    = None
        self.process_guard_thread   = None

        # State
        self.monitor_folder = ""
        self.monitoring     = False
        self._event_bucket  = 0   # count events per tick for the chart

        self._init_db()
        self._build_ui()
        self._apply_styles()

        # Refresh timer (UI updates every second)
        self.ui_timer = QTimer()
        self.ui_timer.timeout.connect(self._ui_tick)
        self.ui_timer.start(1000)

    # ── DB ───────────────────────────────────────────────────────────────────
    def _init_db(self):
        self.db = sqlite3.connect("threat_logs.db", check_same_thread=False)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event     TEXT,
                path      TEXT,
                level     TEXT,
                details   TEXT
            )""")
        self.db.commit()

    def _log_to_db(self, event, path, level, details=""):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.db.execute(
            "INSERT INTO logs(timestamp,event,path,level,details) VALUES(?,?,?,?,?)",
            (ts, event, path, level, details)
        )
        self.db.commit()

    # ── UI Build ─────────────────────────────────────────────────────────────
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setSpacing(8)
        root.setContentsMargins(10, 10, 10, 10)

        # Header
        root.addWidget(self._build_header())

        # Stat cards row
        root.addWidget(self._build_stat_row())

        # Main tabs
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_monitoring_tab(),  "📡  Live Monitoring")
        self.tabs.addTab(self._build_logs_tab(),        "🛡  Threat Logs")
        self.tabs.addTab(self._build_chart_tab(),       "📊  Activity Graph")
        self.tabs.addTab(self._build_recovery_tab(),    "🔄  Recovery")
        self.tabs.addTab(self._build_process_tab(),     "⚙  Processes")
        root.addWidget(self.tabs)

        # Status bar
        root.addWidget(self._build_status_bar())

    def _build_header(self):
        frame = QFrame()
        layout = QHBoxLayout(frame)

        title = QLabel("[ RANSOMWARE DETECTION & PREVENTION SYSTEM ]")
        title.setObjectName("titleLabel")
        layout.addWidget(title)

        layout.addStretch()

        self.risk_label = QLabel("RISK: ● LOW")
        self.risk_label.setStyleSheet(f"color:{ACCENT_GREEN}; font-size:13px; font-weight:bold;")
        layout.addWidget(self.risk_label)

        return frame

    def _build_stat_row(self):
        frame = QFrame()
        layout = QHBoxLayout(frame)
        layout.setSpacing(10)

        self.card_events   = StatCard("EVENTS DETECTED",   "0",    ACCENT_CYAN)
        self.card_threats  = StatCard("THREATS BLOCKED",   "0",    ACCENT_RED)
        self.card_backups  = StatCard("FILES BACKED UP",   "0",    ACCENT_GREEN)
        self.card_procs    = StatCard("SUSPICIOUS PROCS",  "0",    ACCENT_AMBER)

        for c in [self.card_events, self.card_threats, self.card_backups, self.card_procs]:
            layout.addWidget(c)

        return frame

    # ── Monitoring Tab ────────────────────────────────────────────────────────
    def _build_monitoring_tab(self):
        w = QWidget()
        layout = QVBoxLayout(w)

        # Controls
        ctrl = QHBoxLayout()
        self.folder_label = QLabel("No folder selected")
        self.folder_label.setStyleSheet(f"color:{TEXT_MUTED};")
        ctrl.addWidget(self.folder_label)

        ctrl.addStretch()

        btn_select = QPushButton("📁  Select Folder")
        btn_select.clicked.connect(self._select_folder)
        ctrl.addWidget(btn_select)

        self.btn_start = QPushButton("▶  START MONITORING")
        self.btn_start.setObjectName("startBtn")
        self.btn_start.clicked.connect(self._start_monitoring)
        ctrl.addWidget(self.btn_start)

        self.btn_stop = QPushButton("■  STOP")
        self.btn_stop.setObjectName("stopBtn")
        self.btn_stop.clicked.connect(self._stop_monitoring)
        self.btn_stop.setEnabled(False)
        ctrl.addWidget(self.btn_stop)

        layout.addLayout(ctrl)

        # Live event log
        self.live_log = QTextEdit()
        self.live_log.setReadOnly(True)
        self.live_log.setMinimumHeight(200)
        layout.addWidget(QLabel("Live Event Stream:"))
        layout.addWidget(self.live_log)

        # Monitored extensions
        ext_box = QGroupBox("Extension Watchlist")
        ext_layout = QHBoxLayout(ext_box)
        for ext in [".encrypted", ".locked", ".crypto", ".crypt", ".enc", ".ransom", ".wnry"]:
            lbl = QLabel(ext)
            lbl.setStyleSheet(f"color:{ACCENT_RED}; background:{DARK_BG};"
                              f"border:1px solid {BORDER}; padding:3px 6px; border-radius:3px;")
            ext_layout.addWidget(lbl)
        ext_layout.addStretch()
        layout.addWidget(ext_box)

        return w

    # ── Threat Logs Tab ───────────────────────────────────────────────────────
    def _build_logs_tab(self):
        w = QWidget()
        layout = QVBoxLayout(w)

        ctrl = QHBoxLayout()
        btn_refresh = QPushButton("↻  Refresh")
        btn_refresh.clicked.connect(self._refresh_logs_table)
        ctrl.addWidget(btn_refresh)

        btn_export = QPushButton("⬇  Export CSV")
        btn_export.clicked.connect(self._export_csv)
        ctrl.addWidget(btn_export)

        btn_clear = QPushButton("🗑  Clear Logs")
        btn_clear.clicked.connect(self._clear_logs)
        ctrl.addWidget(btn_clear)
        ctrl.addStretch()
        layout.addLayout(ctrl)

        self.logs_table = QTableWidget(0, 5)
        self.logs_table.setHorizontalHeaderLabels(
            ["Timestamp", "Event", "Path", "Risk Level", "Details"]
        )
        self.logs_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.logs_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.logs_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.logs_table)

        return w

    # ── Chart Tab ─────────────────────────────────────────────────────────────
    def _build_chart_tab(self):
        w = QWidget()
        layout = QVBoxLayout(w)
        self.chart = FileActivityChart()
        layout.addWidget(self.chart)
        return w

    # ── Recovery Tab ─────────────────────────────────────────────────────────
    def _build_recovery_tab(self):
        w = QWidget()
        layout = QVBoxLayout(w)

        grp = QGroupBox("Restore Files from Backup")
        grp_layout = QVBoxLayout(grp)

        info = QLabel("Select a file to restore from the most recent backup snapshot.")
        info.setStyleSheet(f"color:{TEXT_MUTED};")
        grp_layout.addWidget(info)

        ctrl = QHBoxLayout()
        self.restore_input = QLabel("No file selected")
        self.restore_input.setStyleSheet(f"color:{TEXT_MUTED};")
        ctrl.addWidget(self.restore_input)
        ctrl.addStretch()

        btn_pick = QPushButton("📂  Pick File")
        btn_pick.clicked.connect(self._pick_restore_file)
        ctrl.addWidget(btn_pick)

        btn_restore = QPushButton("🔄  Restore Now")
        btn_restore.clicked.connect(self._restore_file)
        ctrl.addWidget(btn_restore)
        grp_layout.addLayout(ctrl)

        layout.addWidget(grp)

        # Recovery stats
        stats_grp = QGroupBox("Recovery Statistics")
        stats_layout = QGridLayout(stats_grp)

        self.lbl_backup_count   = QLabel("0")
        self.lbl_restore_count  = QLabel("0")
        self.lbl_success_rate   = QLabel("N/A")
        self.restore_progress   = QProgressBar()
        self.restore_progress.setValue(0)

        for row, (label, widget) in enumerate([
            ("Total Backups:",   self.lbl_backup_count),
            ("Restorations:",    self.lbl_restore_count),
            ("Success Rate:",    self.lbl_success_rate),
            ("Last Operation:",  self.restore_progress),
        ]):
            stats_layout.addWidget(QLabel(label), row, 0)
            stats_layout.addWidget(widget,         row, 1)

        layout.addWidget(stats_grp)
        layout.addStretch()
        return w

    # ── Process Tab ──────────────────────────────────────────────────────────
    def _build_process_tab(self):
        w = QWidget()
        layout = QVBoxLayout(w)

        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("Suspicious Process Monitor"))
        ctrl.addStretch()
        btn_kill = QPushButton("☠  Kill Selected Process")
        btn_kill.clicked.connect(self._kill_selected_process)
        btn_kill.setStyleSheet(f"border-color:{ACCENT_RED}; color:{ACCENT_RED};")
        ctrl.addWidget(btn_kill)
        layout.addLayout(ctrl)

        self.proc_table = QTableWidget(0, 5)
        self.proc_table.setHorizontalHeaderLabels(
            ["PID", "Name", "CPU%", "Disk I/O (MB)", "Status"]
        )
        self.proc_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.proc_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.proc_table)

        return w

    def _build_status_bar(self):
        frame = QFrame()
        frame.setStyleSheet(f"border-top:1px solid {BORDER};")
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(4, 4, 4, 4)

        self.status_label = QLabel("● IDLE  |  System ready")
        self.status_label.setObjectName("statusLabel")
        layout.addWidget(self.status_label)

        layout.addStretch()
        layout.addWidget(QLabel(f"v1.0  |  Educational Use Only"))

        return frame

    def _apply_styles(self):
        self.setStyleSheet(STYLESHEET)

    # ── Actions ──────────────────────────────────────────────────────────────
    def _select_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Protect")
        if folder:
            self.monitor_folder = folder
            self.folder_label.setText(f"📁  {folder}")
            self.backup_mgr.set_watch_folder(folder)
            self._append_live("INFO", f"Folder selected: {folder}")

    def _start_monitoring(self):
        if not self.monitor_folder:
            QMessageBox.warning(self, "No Folder", "Please select a folder to monitor first.")
            return
        if self.monitoring:
            return

        self.monitoring = True
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.status_label.setText("● ACTIVE  |  Monitoring in progress...")
        self.status_label.setStyleSheet(f"color:{ACCENT_GREEN};")

        # File monitor thread
        self.file_monitor_thread = FileMonitorThread(self.monitor_folder)
        self.file_monitor_thread.event_signal.connect(self._on_file_event)
        self.file_monitor_thread.start()

        # Process guard thread
        self.process_guard_thread = ProcessGuardThread()
        self.process_guard_thread.suspicious_signal.connect(self._on_suspicious_process)
        self.process_guard_thread.update_signal.connect(self._refresh_process_table)
        self.process_guard_thread.start()

        self._append_live("START", "Monitoring started.")

    def _stop_monitoring(self):
        if not self.monitoring:
            return
        self.monitoring = False

        if self.file_monitor_thread:
            self.file_monitor_thread.stop()
            self.file_monitor_thread = None

        if self.process_guard_thread:
            self.process_guard_thread.stop()
            self.process_guard_thread = None

        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.status_label.setText("● IDLE  |  Monitoring stopped")
        self.status_label.setStyleSheet(f"color:{TEXT_MUTED};")
        self._append_live("STOP", "Monitoring stopped.")

    def _on_file_event(self, event_type: str, path: str):
        """Called from FileMonitorThread when a file event occurs."""
        self._event_bucket += 1

        level, details = self.detector.analyze(event_type, path)
        self._append_live(event_type, path, level)

        # Backup if file is being modified
        if event_type in ("modified", "created") and os.path.isfile(path):
            backed = self.backup_mgr.backup_file(path)
            if backed:
                count = int(self.card_backups.val_lbl.text())
                self.card_backups.update_value(count + 1)

        # Update counters
        count = int(self.card_events.val_lbl.text())
        self.card_events.update_value(count + 1)

        # Log to DB
        self._log_to_db(event_type, path, level, details)

        # Alert on HIGH/MEDIUM
        if level in ("HIGH", "MEDIUM"):
            t_count = int(self.card_threats.val_lbl.text())
            self.card_threats.update_value(t_count + 1)
            self._update_risk(level)
            AlertDialog(f"Suspicious {event_type} detected", details, level, self).show()

    def _on_suspicious_process(self, pid: int, name: str, reason: str):
        count = int(self.card_procs.val_lbl.text())
        self.card_procs.update_value(count + 1)
        self._log_to_db("SUSPICIOUS_PROC", name, "HIGH", f"PID={pid} | {reason}")
        self._append_live("PROCESS", f"PID {pid} ({name}): {reason}", "HIGH")
        AlertDialog("Suspicious Process", f"Process '{name}' (PID {pid})\n{reason}", "HIGH", self).show()

    def _refresh_process_table(self, procs: list):
        self.proc_table.setRowCount(0)
        for p in procs:
            row = self.proc_table.rowCount()
            self.proc_table.insertRow(row)
            self.proc_table.setItem(row, 0, QTableWidgetItem(str(p["pid"])))
            self.proc_table.setItem(row, 1, QTableWidgetItem(p["name"]))
            self.proc_table.setItem(row, 2, QTableWidgetItem(f"{p['cpu']:.1f}"))
            self.proc_table.setItem(row, 3, QTableWidgetItem(f"{p['disk_mb']:.2f}"))
            status_item = QTableWidgetItem(p["status"])
            if p["status"] == "SUSPICIOUS":
                status_item.setForeground(QColor(ACCENT_RED))
            self.proc_table.setItem(row, 4, status_item)

    def _kill_selected_process(self):
        row = self.proc_table.currentRow()
        if row < 0:
            return
        pid = int(self.proc_table.item(row, 0).text())
        name = self.proc_table.item(row, 1).text()
        if self.process_guard_thread:
            result = self.process_guard_thread.kill_process(pid)
            msg = f"Process {name} (PID {pid}) {'killed.' if result else 'could not be killed.'}"
            self._append_live("KILL", msg, "HIGH" if result else "LOW")

    def _pick_restore_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Restore")
        if path:
            self._restore_target = path
            self.restore_input.setText(path)

    def _restore_file(self):
        if not hasattr(self, "_restore_target"):
            QMessageBox.warning(self, "No File", "Select a file to restore first.")
            return
        self.restore_progress.setValue(30)
        success = self.backup_mgr.restore_file(self._restore_target)
        self.restore_progress.setValue(100 if success else 0)

        r = int(self.lbl_restore_count.text()) + 1
        self.lbl_restore_count.setText(str(r))
        b = int(self.lbl_backup_count.text())
        if b > 0:
            pct = round(r / b * 100)
            self.lbl_success_rate.setText(f"{pct}%")

        QMessageBox.information(
            self, "Restore",
            "✅ File restored successfully!" if success else "❌ No backup found for this file."
        )

    def _append_live(self, event_type: str, detail: str, level: str = "INFO"):
        color = {
            "HIGH":   ACCENT_RED,
            "MEDIUM": ACCENT_AMBER,
            "LOW":    ACCENT_GREEN,
            "INFO":   TEXT_MUTED,
            "START":  ACCENT_CYAN,
            "STOP":   ACCENT_AMBER,
            "KILL":   ACCENT_RED,
            "PROCESS": ACCENT_RED,
        }.get(level, TEXT_MUTED)

        ts = datetime.now().strftime("%H:%M:%S")
        line = (
            f'<span style="color:{TEXT_MUTED};">[{ts}]</span> '
            f'<span style="color:{color};">[{event_type}]</span> '
            f'<span style="color:{TEXT_PRIMARY};">{detail}</span>'
        )
        self.live_log.append(line)
        self.live_log.verticalScrollBar().setValue(
            self.live_log.verticalScrollBar().maximum()
        )

    def _update_risk(self, level: str):
        mapping = {
            "LOW":    (ACCENT_GREEN, "● LOW"),
            "MEDIUM": (ACCENT_AMBER, "▲ MEDIUM"),
            "HIGH":   (ACCENT_RED,   "■ HIGH"),
        }
        color, text = mapping.get(level, (ACCENT_GREEN, "● LOW"))
        self.risk_label.setStyleSheet(f"color:{color}; font-size:13px; font-weight:bold;")
        self.risk_label.setText(f"RISK: {text}")

    def _refresh_logs_table(self):
        cur = self.db.execute(
            "SELECT timestamp,event,path,level,details FROM logs ORDER BY id DESC LIMIT 200"
        )
        rows = cur.fetchall()
        self.logs_table.setRowCount(0)
        level_colors = {"HIGH": ACCENT_RED, "MEDIUM": ACCENT_AMBER, "LOW": ACCENT_GREEN}
        for r in rows:
            row_idx = self.logs_table.rowCount()
            self.logs_table.insertRow(row_idx)
            for col, val in enumerate(r):
                item = QTableWidgetItem(str(val))
                if col == 3:  # level column
                    item.setForeground(QColor(level_colors.get(val, TEXT_MUTED)))
                self.logs_table.setItem(row_idx, col, item)

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Logs", "threat_logs.csv", "CSV Files (*.csv)"
        )
        if not path:
            return
        cur = self.db.execute("SELECT timestamp,event,path,level,details FROM logs")
        rows = cur.fetchall()
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["Timestamp", "Event", "Path", "Level", "Details"])
            w.writerows(rows)
        QMessageBox.information(self, "Export", f"Logs exported to:\n{path}")

    def _clear_logs(self):
        self.db.execute("DELETE FROM logs")
        self.db.commit()
        self._refresh_logs_table()

    def _ui_tick(self):
        """Called every second for chart updates."""
        self.chart.push(self._event_bucket)
        self._event_bucket = 0

        # Update backup count label
        self.lbl_backup_count.setText(str(self.backup_mgr.backup_count()))

    def closeEvent(self, event):
        self._stop_monitoring()
        self.db.close()
        event.accept()


# ─── Entry Point ─────────────────────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setApplicationName("RansomGuard")
    win = MainWindow()
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
