"""
process_guard.py - Process Monitor & Guard
- Continuously scans running processes
- Flags processes with abnormal CPU/disk I/O
- Provides kill capability for suspicious processes
- Emits Qt signals to the GUI

Educational use only.
"""

import os
import time
import psutil
from PyQt5.QtCore import QThread, pyqtSignal


# ─── Thresholds ───────────────────────────────────────────────────────────────
CPU_THRESHOLD_PCT   = 60.0    # CPU% above this is suspicious
DISK_MB_THRESHOLD   = 50.0    # Disk writes > 50 MB/s is suspicious

# Known benign process names to ignore (partial match, lowercase)
WHITELIST_NAMES = {
    "system idle process", "system", "registry", "smss.exe",
    "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe",
    # Linux equivalents
    "kthreadd", "ksoftirqd", "migration", "watchdog",
    "rcu_sched", "irq", "kworker", "systemd",
}


class ProcessGuardThread(QThread):
    """
    Monitors all running processes every 3 seconds.
    Signals:
      suspicious_signal(pid, name, reason) — emitted when a process looks bad
      update_signal(list)                  — full list for the process table
    """

    suspicious_signal = pyqtSignal(int, str, str)   # pid, name, reason
    update_signal     = pyqtSignal(list)             # list of process dicts

    def __init__(self, parent=None):
        super().__init__(parent)
        self._stop_flag = False
        self._alerted: set[int] = set()    # avoid spamming alerts for same pid

    def run(self):
        while not self._stop_flag:
            procs = self._scan_processes()
            self.update_signal.emit(procs)
            for p in procs:
                if p["status"] == "SUSPICIOUS" and p["pid"] not in self._alerted:
                    self._alerted.add(p["pid"])
                    self.suspicious_signal.emit(p["pid"], p["name"], p["reason"])
            time.sleep(3)

    def stop(self):
        self._stop_flag = True
        self.wait(4000)

    def kill_process(self, pid: int) -> bool:
        """Attempt to terminate a process by PID. Returns True if successful."""
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()   # force-kill if terminate didn't work
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, ProcessLookupError):
            return False

    # ── Internals ─────────────────────────────────────────────────────────────
    def _scan_processes(self) -> list[dict]:
        results = []
        for proc in psutil.process_iter(
            ["pid", "name", "cpu_percent", "io_counters", "status"]
        ):
            try:
                info = proc.info
                name = (info["name"] or "unknown").lower()

                # Skip whitelisted processes
                if any(w in name for w in WHITELIST_NAMES):
                    continue

                cpu = info.get("cpu_percent") or 0.0
                io  = info.get("io_counters")
                # disk write bytes → MB  (cumulative; use as proxy)
                disk_mb = (io.write_bytes / (1024 * 1024)) if io else 0.0

                status = "NORMAL"
                reason = ""

                if cpu > CPU_THRESHOLD_PCT:
                    status = "SUSPICIOUS"
                    reason = f"High CPU usage: {cpu:.1f}%"
                elif disk_mb > DISK_MB_THRESHOLD:
                    status = "SUSPICIOUS"
                    reason = f"High disk writes: {disk_mb:.1f} MB"

                results.append({
                    "pid":     info["pid"],
                    "name":    info["name"] or "unknown",
                    "cpu":     cpu,
                    "disk_mb": disk_mb,
                    "status":  status,
                    "reason":  reason,
                })

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Sort: suspicious first, then by CPU desc
        results.sort(key=lambda x: (x["status"] != "SUSPICIOUS", -x["cpu"]))
        return results[:50]   # return top 50 processes
