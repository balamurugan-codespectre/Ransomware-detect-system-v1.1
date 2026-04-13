"""
backup.py - Automatic Backup & Restore Manager
- Backs up files before/after modification
- Keeps versioned history (up to MAX_VERSIONS per file)
- Restores files on demand

Educational use only.
"""

import os
import shutil
import hashlib
import json
import time
from datetime import datetime
from pathlib import Path


BACKUP_ROOT   = os.path.join(os.path.expanduser("~"), ".ransomguard_backups")
MAX_VERSIONS  = 5        # max backup versions per file
MAX_FILE_SIZE = 100 * 1024 * 1024   # 100 MB — skip huge files


class BackupManager:
    """
    Manages a simple versioned backup store under BACKUP_ROOT.
    Structure:
        ~/.ransomguard_backups/
            <file_hash>/
                meta.json          # original path + timestamps
                v1.bak
                v2.bak
                ...
    """

    def __init__(self):
        os.makedirs(BACKUP_ROOT, exist_ok=True)
        self._watch_folder = ""
        self._backup_log: list[dict] = []   # in-memory log for quick counting

    # ── Configuration ─────────────────────────────────────────────────────────
    def set_watch_folder(self, folder: str):
        self._watch_folder = folder

    # ── Backup ───────────────────────────────────────────────────────────────
    def backup_file(self, path: str) -> bool:
        """
        Creates a versioned backup of `path`.
        Returns True on success.
        """
        try:
            if not os.path.isfile(path):
                return False
            size = os.path.getsize(path)
            if size == 0 or size > MAX_FILE_SIZE:
                return False

            key     = self._file_key(path)
            bak_dir = os.path.join(BACKUP_ROOT, key)
            os.makedirs(bak_dir, exist_ok=True)

            meta = self._load_meta(bak_dir, path)

            # Check if content actually changed since last backup
            current_hash = self._content_hash(path)
            if meta.get("last_hash") == current_hash:
                return False   # identical — skip

            # Rotate versions
            versions = sorted(
                [f for f in os.listdir(bak_dir) if f.startswith("v") and f.endswith(".bak")]
            )
            while len(versions) >= MAX_VERSIONS:
                os.remove(os.path.join(bak_dir, versions.pop(0)))

            next_v = len(versions) + 1
            dest   = os.path.join(bak_dir, f"v{next_v}.bak")
            shutil.copy2(path, dest)

            meta["last_hash"]  = current_hash
            meta["original"]   = path
            meta["updated_at"] = datetime.now().isoformat()
            self._save_meta(bak_dir, meta)

            self._backup_log.append({"path": path, "ts": time.time(), "ver": next_v})
            return True

        except (OSError, PermissionError, shutil.Error):
            return False

    # ── Restore ──────────────────────────────────────────────────────────────
    def restore_file(self, path: str) -> bool:
        """
        Restores the most recent backup of `path`.
        Returns True on success.
        """
        try:
            key     = self._file_key(path)
            bak_dir = os.path.join(BACKUP_ROOT, key)

            if not os.path.isdir(bak_dir):
                return False

            versions = sorted(
                [f for f in os.listdir(bak_dir) if f.startswith("v") and f.endswith(".bak")]
            )
            if not versions:
                return False

            latest = os.path.join(bak_dir, versions[-1])
            # Restore to original location (and keep a .before_restore copy)
            if os.path.exists(path):
                shutil.copy2(path, path + ".before_restore")
            shutil.copy2(latest, path)
            return True

        except (OSError, PermissionError, shutil.Error):
            return False

    # ── Stats ─────────────────────────────────────────────────────────────────
    def backup_count(self) -> int:
        return len(self._backup_log)

    def list_backed_files(self) -> list[str]:
        """Return list of original paths that have at least one backup."""
        result = []
        for key in os.listdir(BACKUP_ROOT):
            bak_dir = os.path.join(BACKUP_ROOT, key)
            meta_path = os.path.join(bak_dir, "meta.json")
            if os.path.isfile(meta_path):
                with open(meta_path) as f:
                    meta = json.load(f)
                result.append(meta.get("original", "Unknown"))
        return result

    # ── Internals ─────────────────────────────────────────────────────────────
    @staticmethod
    def _file_key(path: str) -> str:
        """Stable key derived from the canonical path."""
        return hashlib.md5(os.path.abspath(path).encode()).hexdigest()

    @staticmethod
    def _content_hash(path: str) -> str:
        """Quick MD5 hash of file content."""
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _load_meta(bak_dir: str, path: str) -> dict:
        meta_path = os.path.join(bak_dir, "meta.json")
        if os.path.isfile(meta_path):
            with open(meta_path) as f:
                return json.load(f)
        return {"original": path}

    @staticmethod
    def _save_meta(bak_dir: str, meta: dict):
        with open(os.path.join(bak_dir, "meta.json"), "w") as f:
            json.dump(meta, f, indent=2)
