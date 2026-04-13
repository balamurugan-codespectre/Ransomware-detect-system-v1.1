"""
ml_model.py - ML-Based Anomaly Detection (Isolation Forest)
Features used per time-window:
  - file_event_rate   : events per second in the last window
  - rename_ratio      : fraction of events that are renames
  - avg_entropy       : mean file entropy seen
  - cpu_pct           : average CPU percent of top processes
  - unique_extensions : number of distinct extensions modified

The model is pre-trained on synthetic "normal" data and can be updated
on-the-fly as the system sees more activity.

Educational use only.
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os
import time
import collections
import math


MODEL_PATH  = "ransomguard_model.joblib"
SCALER_PATH = "ransomguard_scaler.joblib"


def _synthetic_normal_data(n=500) -> np.ndarray:
    """
    Generate synthetic 'normal' operating samples.
    Normal = low event rates, low entropy, low CPU, few extensions.
    """
    rng = np.random.default_rng(42)
    data = np.column_stack([
        rng.uniform(0, 2, n),       # file_event_rate: 0-2 /s
        rng.uniform(0, 0.1, n),     # rename_ratio: <10%
        rng.uniform(3.5, 6.5, n),   # avg_entropy: normal files
        rng.uniform(0, 20, n),      # cpu_pct
        rng.integers(1, 4, n),      # unique_extensions: 1-3
    ]).astype(float)
    return data


class AnomalyDetector:
    """
    Isolation Forest wrapper with online feature accumulation.
    Usage:
        detector = AnomalyDetector()
        detector.record_event(event_type, entropy, cpu)
        score = detector.score_window()   # -1.0 (anomaly) to +1.0 (normal)
    """

    def __init__(self, contamination=0.05):
        self._scaler = StandardScaler()
        self._model  = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        self._trained = False

        # Rolling window (last 60 seconds of events)
        self._window: collections.deque = collections.deque()
        self._window_duration = 60  # seconds

        # Load or train
        if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH):
            self._load()
        else:
            self._pretrain()

    # ── Public API ────────────────────────────────────────────────────────────
    def record_event(
        self,
        event_type: str,
        entropy: float = 0.0,
        cpu_pct: float = 0.0,
        extension: str = "",
    ):
        """Record a single file event into the sliding window."""
        self._window.append({
            "ts":         time.time(),
            "event_type": event_type,
            "entropy":    entropy,
            "cpu":        cpu_pct,
            "ext":        extension.lower(),
        })
        self._prune_window()

    def score_window(self) -> float:
        """
        Score the current window.
        Returns: float in [-1, +1]
          -1 = highly anomalous (ransomware-like)
          +1 = normal
        Returns 1.0 (normal) if insufficient data.
        """
        if not self._trained or len(self._window) < 5:
            return 1.0

        features = self._extract_features()
        X = np.array([features])
        X_scaled = self._scaler.transform(X)
        # decision_function returns negative for anomalies
        raw = float(self._model.decision_function(X_scaled)[0])
        # Clamp to [-1, 1]
        return max(-1.0, min(1.0, raw))

    def is_anomaly(self) -> bool:
        """Returns True if the current window looks anomalous."""
        if not self._trained or len(self._window) < 5:
            return False
        features = self._extract_features()
        X_scaled = self._scaler.transform(np.array([features]))
        return int(self._model.predict(X_scaled)[0]) == -1

    def update_model(self, extra_samples: np.ndarray):
        """Incrementally retrain on additional observed data."""
        normal = _synthetic_normal_data(300)
        combined = np.vstack([normal, extra_samples])
        combined_scaled = self._scaler.fit_transform(combined)
        self._model.fit(combined_scaled)
        self._trained = True
        self._save()

    # ── Internal ──────────────────────────────────────────────────────────────
    def _pretrain(self):
        """Train on synthetic normal data."""
        data   = _synthetic_normal_data(500)
        scaled = self._scaler.fit_transform(data)
        self._model.fit(scaled)
        self._trained = True
        self._save()

    def _extract_features(self) -> list[float]:
        events = list(self._window)
        n      = len(events)
        if n == 0:
            return [0, 0, 0, 0, 1]

        duration = max(1.0, time.time() - events[0]["ts"])

        event_rate    = n / duration
        rename_ratio  = sum(1 for e in events if e["event_type"] == "moved") / n
        avg_entropy   = sum(e["entropy"] for e in events) / n
        avg_cpu       = sum(e["cpu"] for e in events) / n
        unique_exts   = len({e["ext"] for e in events if e["ext"]})

        return [event_rate, rename_ratio, avg_entropy, avg_cpu, float(unique_exts)]

    def _prune_window(self):
        cutoff = time.time() - self._window_duration
        while self._window and self._window[0]["ts"] < cutoff:
            self._window.popleft()

    def _save(self):
        try:
            joblib.dump(self._model,  MODEL_PATH)
            joblib.dump(self._scaler, SCALER_PATH)
        except Exception:
            pass

    def _load(self):
        try:
            self._model   = joblib.load(MODEL_PATH)
            self._scaler  = joblib.load(SCALER_PATH)
            self._trained = True
        except Exception:
            self._pretrain()
