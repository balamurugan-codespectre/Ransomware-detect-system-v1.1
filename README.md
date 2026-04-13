# 🛡 Ransomware Detection & Prevention System
### Educational Cybersecurity Project

> **⚠ DISCLAIMER:** This project is built **for educational purposes only**. It simulates ransomware *detection* behavior, not actual ransomware. No real encryption or malicious code is included.

---

## 📁 Project Structure

```
ransomware_detector/
├── main.py               ← PyQt5 GUI Dashboard
├── detector.py           ← Threat detection engine
├── monitor.py            ← Real-time file system watcher (watchdog)
├── backup.py             ← Automatic backup & restore system
├── process_guard.py      ← Process monitoring & kill capability
├── ml_model.py           ← Isolation Forest anomaly detection
├── simulate_ransomware.py← Safe behavior simulator (test script)
├── requirements.txt      ← Python dependencies
└── README.md
```

---

## ⚙ Installation

### 1. Prerequisites
- Python 3.9 or higher
- pip

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

Or individually:
```bash
pip install PyQt5 watchdog psutil scikit-learn matplotlib joblib numpy
```

### 3. On Linux/macOS — PyQt5 system deps
```bash
# Ubuntu/Debian
sudo apt-get install python3-pyqt5 python3-pyqt5.qtwidgets

# macOS (via Homebrew)
brew install pyqt5
```

---

## 🚀 Running the Application

```bash
python main.py
```

---

## 🧪 Running the Safe Simulator

In a **second terminal**, after starting the GUI:

```bash
# Default — creates test folder on Desktop
python simulate_ransomware.py

# Custom folder (point to what the GUI is monitoring)
python simulate_ransomware.py --folder /path/to/test_folder --files 30

# Keep test files for manual inspection
python simulate_ransomware.py --no-cleanup
```

### What the Simulator Does (in 5 phases):
| Phase | Action | Expected Detection |
|-------|--------|--------------------|
| 1 | Creates 20 `.txt/.docx/.pdf` files | Normal activity |
| 2 | Overwrites all with random bytes | MEDIUM → HIGH (high entropy + write rate) |
| 3 | Renames all to `.encrypted` | **HIGH ALERT** (ransomware extension + mass rename) |
| 4 | Drops a fake `READ_ME.txt` | Created file logged |
| 5 | Cleans up test files | Normal |

---

## 🎛 GUI Features

### Live Monitoring Panel
- Select any folder to protect
- Start/Stop monitoring with one click
- Real-time color-coded event stream

### Threat Detection Logs
- Filterable event table with timestamps
- Risk levels: LOW / MEDIUM / HIGH
- Export all logs to CSV

### Activity Graph
- Live chart showing file event rate
- Red spike indicators for abnormal activity

### Recovery Tab
- Restore any backed-up file with one click
- Shows backup count and success rate

### Process Monitor
- Top processes by CPU/disk usage
- One-click suspicious process kill

---

## 🔬 Detection Methods

| Method | Description |
|--------|-------------|
| **Extension Blacklist** | Detects 20+ known ransomware file extensions |
| **Write Frequency** | Flags >8 writes/10s to same folder |
| **Mass Rename Detection** | Flags >5 renames/10s |
| **Entropy Analysis** | Shannon entropy >7.2 bits/byte = likely encrypted |
| **ML (Isolation Forest)** | Anomaly detection on combined feature vector |
| **Process Guard** | Flags processes with CPU >60% or disk >50 MB writes |

---

## 📦 Backup System

- Automatically backs up files **before modification**
- Stores up to **5 versions** per file
- Location: `~/.ransomguard_backups/`
- Skips files >100 MB or with no content change

---

## 🗃 Database

All events are logged to `threat_logs.db` (SQLite):
```sql
CREATE TABLE logs (
    id        INTEGER PRIMARY KEY,
    timestamp TEXT,
    event     TEXT,
    path      TEXT,
    level     TEXT,   -- LOW | MEDIUM | HIGH
    details   TEXT
);
```

---

## 🔧 Configuration (edit detector.py)

```python
_window_seconds    = 10    # analysis time window
_write_threshold   = 8     # writes/window before alert
_rename_threshold  = 5     # renames/window before alert
_entropy_threshold = 7.2   # bits/byte threshold
```

---

## ✅ Tech Stack

| Component | Library |
|-----------|---------|
| GUI | PyQt5 |
| File Monitoring | watchdog |
| Process Monitoring | psutil |
| ML Anomaly Detection | scikit-learn (Isolation Forest) |
| Charts | matplotlib |
| Database | SQLite3 (built-in) |
| Serialization | joblib |

---

*For educational purposes only. No malicious code is present.*
