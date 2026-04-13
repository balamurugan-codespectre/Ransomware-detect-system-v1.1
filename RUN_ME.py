#!/usr/bin/env python3
"""
RUN_ME.py — One-click installer + launcher
Just double-click this file or run: python RUN_ME.py
Works on Windows, macOS, and Linux.
"""

import subprocess
import sys
import os

REQUIRED = [
    "PyQt5",
    "watchdog",
    "psutil",
    "scikit-learn",
    "matplotlib",
    "joblib",
    "numpy",
]

print("=" * 55)
print("  RANSOMWARE DETECTION & PREVENTION SYSTEM")
print("  Auto-Setup + Launcher")
print("=" * 55)
print()

# Step 1: Install dependencies
print("[1/2] Installing dependencies...")
for pkg in REQUIRED:
    print(f"      Installing {pkg}...", end=" ", flush=True)
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", pkg, "--quiet"],
        capture_output=True
    )
    if result.returncode == 0:
        print("OK")
    else:
        print("FAILED (may already be installed)")

print()
print("[2/2] Launching RansomGuard Dashboard...")
print()

# Step 2: Launch main app
os.chdir(os.path.dirname(os.path.abspath(__file__)))
subprocess.run([sys.executable, "main.py"])
