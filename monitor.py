"""
monitor.py - Real-Time File System Watcher
Uses the 'watchdog' library to observe a directory for:
- File creation, modification, deletion, renaming

Emits events to the GUI via Qt signals.
Educational use only.
"""

import os
import time
from PyQt5.QtCore import QThread, pyqtSignal
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class _RansomHandler(FileSystemEventHandler):
    """
    Watchdog event handler that forwards events to the Qt signal.
    """

    def __init__(self, signal):
        super().__init__()
        self._signal = signal  # pyqtSignal(str, str)

    def on_modified(self, event):
        if not event.is_directory:
            self._signal.emit("modified", event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._signal.emit("created", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._signal.emit("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            # Report destination path so extension analysis works correctly
            self._signal.emit("moved", event.dest_path)


class FileMonitorThread(QThread):
    """
    QThread wrapper around a watchdog Observer.
    Emits (event_type, path) for every file system event.
    """

    event_signal = pyqtSignal(str, str)  # (event_type, absolute_path)

    def __init__(self, folder: str, parent=None):
        super().__init__(parent)
        self.folder = folder
        self._stop_flag = False
        self._observer = None

    def run(self):
        handler = _RansomHandler(self.event_signal)
        self._observer = Observer()
        self._observer.schedule(handler, self.folder, recursive=True)
        self._observer.start()

        try:
            while not self._stop_flag:
                time.sleep(0.25)
        finally:
            self._observer.stop()
            self._observer.join()

    def stop(self):
        self._stop_flag = True
        if self._observer:
            self._observer.stop()
        self.wait(3000)   # wait up to 3 s for thread to finish
