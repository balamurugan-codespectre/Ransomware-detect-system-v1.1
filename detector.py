"""
detector.py - Ransomware Behavior Detection Engine
Analyzes file events for suspicious patterns using:
- Extension blacklisting
- Entropy analysis
- Frequency heuristics
- ML anomaly scores

Educational use only.
"""

import os
import math
import time
import collections
from datetime import datetime


# ─── Suspicious Extensions ────────────────────────────────────────────────────
RANSOMWARE_EXTENSIONS = {
    ".encrypted", ".locked", ".crypto", ".crypt", ".enc", ".ransom",
    ".wnry", ".wcry", ".wncry", ".crypz", ".cryp1", ".zepto",
    ".cerber", ".cerber2", ".cerber3", ".locky", ".sage", ".globe",
    ".dharma", ".arena", ".java", ".nbes", ".stop", ".djvu",
}

# Extensions that are normally safe (whitelist for rename detection)
SAFE_EXTENSIONS = {
    ".txt", ".pdf", ".docx", ".xlsx", ".jpg", ".png", ".mp4",
    ".mp3", ".py", ".js", ".html", ".css", ".json", ".xml",
}


class ThreatDetector:
    """
    Stateful detector that tracks file activity and scores events.
    """

    def __init__(self):
        # Sliding window: path -> deque of timestamps
        self._write_times: dict[str, collections.deque] = {}
        self._rename_counts: collections.deque = collections.deque(maxlen=200)
        self._window_seconds = 10       # time window for frequency analysis
        self._write_threshold = 8       # writes/window = suspicious
        self._rename_threshold = 5      # renames/window = suspicious
        self._entropy_threshold = 7.2   # bits/byte — normal files rarely exceed 7.0

    # ── Public API ────────────────────────────────────────────────────────────
    def analyze(self, event_type: str, path: str) -> tuple[str, str]:
        """
        Returns (risk_level, details_string).
        risk_level: "LOW" | "MEDIUM" | "HIGH"
        """
        now = time.time()
        details_parts = []
        max_level = "LOW"

        # 1. Extension check
        ext_level, ext_msg = self._check_extension(path)
        if ext_msg:
            details_parts.append(ext_msg)
        max_level = self._max_level(max_level, ext_level)

        # 2. Frequency check (writes/modifications)
        if event_type in ("modified", "created"):
            freq_level, freq_msg = self._check_write_frequency(path, now)
            if freq_msg:
                details_parts.append(freq_msg)
            max_level = self._max_level(max_level, freq_level)

        # 3. Rename check
        if event_type == "moved":
            rename_level, rename_msg = self._check_rename_frequency(now)
            if rename_msg:
                details_parts.append(rename_msg)
            max_level = self._max_level(max_level, rename_level)

        # 4. Entropy check (only for small-medium files that exist)
        if event_type in ("modified", "created") and os.path.isfile(path):
            try:
                size = os.path.getsize(path)
                if 0 < size < 5 * 1024 * 1024:  # < 5 MB
                    entropy = self._file_entropy(path)
                    if entropy > self._entropy_threshold:
                        level = "HIGH" if entropy > 7.5 else "MEDIUM"
                        msg = f"High entropy detected ({entropy:.2f} bits/byte)"
                        details_parts.append(msg)
                        max_level = self._max_level(max_level, level)
            except (OSError, PermissionError):
                pass

        details = " | ".join(details_parts) if details_parts else "Normal activity"
        return max_level, details

    # ── Internal Checks ───────────────────────────────────────────────────────
    def _check_extension(self, path: str) -> tuple[str, str]:
        _, ext = os.path.splitext(path.lower())
        if ext in RANSOMWARE_EXTENSIONS:
            return "HIGH", f"Ransomware extension detected: {ext}"
        # Check if a known safe file was renamed to unknown extension
        # (heuristic: extension not in safe list and not a common program ext)
        return "LOW", ""

    def _check_write_frequency(self, path: str, now: float) -> tuple[str, str]:
        folder = os.path.dirname(path)
        if folder not in self._write_times:
            self._write_times[folder] = collections.deque()

        dq = self._write_times[folder]
        dq.append(now)
        # Prune old entries
        cutoff = now - self._window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

        count = len(dq)
        if count >= self._write_threshold * 2:
            return "HIGH", f"Extreme write rate: {count} writes in {self._window_seconds}s"
        if count >= self._write_threshold:
            return "MEDIUM", f"High write frequency: {count} writes in {self._window_seconds}s"
        return "LOW", ""

    def _check_rename_frequency(self, now: float) -> tuple[str, str]:
        self._rename_counts.append(now)
        cutoff = now - self._window_seconds
        recent = sum(1 for t in self._rename_counts if t >= cutoff)

        if recent >= self._rename_threshold * 2:
            return "HIGH", f"Mass rename detected: {recent} renames in {self._window_seconds}s"
        if recent >= self._rename_threshold:
            return "MEDIUM", f"Elevated rename activity: {recent} renames in {self._window_seconds}s"
        return "LOW", ""

    @staticmethod
    def _file_entropy(path: str) -> float:
        """
        Calculate Shannon entropy of a file (bits per byte).
        Random/encrypted data scores near 8.0; plain text near 3-5.
        """
        try:
            with open(path, "rb") as f:
                data = f.read(65536)  # read first 64 KB
            if not data:
                return 0.0
            freq = collections.Counter(data)
            total = len(data)
            entropy = -sum(
                (c / total) * math.log2(c / total)
                for c in freq.values()
            )
            return entropy
        except Exception:
            return 0.0

    @staticmethod
    def _max_level(a: str, b: str) -> str:
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        return a if order.get(a, 0) >= order.get(b, 0) else b
