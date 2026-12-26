"""The Path Inspector Hex inventory perspective, using Beespector's read-only engine.

Path Inspector alone chooses the file or folder.  Inspect Hex inventories regular
files from that target; selecting a visible inventory record displays its bytes.
The separate F4 dialog owns file identification and embedded metadata.
"""
from __future__ import annotations

import os
import stat
import threading
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
    QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
    QPushButton, QSplitter, QTableWidget, QTableWidgetItem,
    QTextEdit, QVBoxLayout, QWidget,
)

from ._support import (ColumnVisibilityController, MetadataHighlighter,
                       NumericTableWidgetItem, apply_metadata_font,
                       export_records_dialog,
                       TabStatusLabel, sources_metadata_stylesheet,
                       SOURCES_METADATA_ACCENT, SOURCES_METADATA_FOREGROUND)
from .hex.byte_source import ByteSource, SourceChangedError, SOURCE_CHANGED_MESSAGE
from .hex.hex_data import FileRecord, FileSnapshot, scan_folder
from .hex.hex_view import HexView
from .hex.formatting import human_size
from .hex.metadata import identification_metadata, embedded_metadata

COLOUR_MODES = (
    ("LinSpectacles Metadata", "off"),
    ("Character Classes", "character_classes"),
    ("Detected Strings", "detected_strings"),
)

HEX_COLUMNS = (
    ("name", "File", 220, "left", True),
    ("extension", "Extension", 95, "left", True),
    ("size", "Size", 110, "right", True),
    ("modified", "Modified", 190, "left", True),
    ("path", "Path", 300, "left", True),
    ("permissions", "Permissions", 115, "left", False),
    ("inode", "Inode", 115, "right", False),
)
SIZE_FILTERS = ("All Files", "Empty Files", "Under 1 MiB", "1 MiB to 100 MiB", "Over 100 MiB")


def _checked(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).lower() in {"1", "true", "yes", "on"}


def _safe_text(value):
    text = str(value)
    truncated = len(text) > 4096
    if truncated:
        text = text[:4096]
    safe = "".join(ch if ch.isprintable() else f"\\u{ord(ch):04X}" for ch in text)
    return safe + (" … [display truncated]" if truncated else "")


class HexMetadataDialog(QDialog):
    """Hex-only F4 dialog in the independent Options → Sources text palette."""

    def __init__(self, page: "PathHexPage", metadata_text: str):
        super().__init__(page)
        record = page.current_record()
        self.setWindowTitle(f"Metadata — {record.name if record else 'File'} — Path Inspector")
        self.resize(850, 625)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)
        view = QTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        view.setObjectName("pathHexMetadata")
        font = page.owner._metadata_font
        apply_metadata_font(view, font.toString())
        self.highlighter = MetadataHighlighter(view.document())
        self.highlighter.set_colors(QColor(SOURCES_METADATA_ACCENT),
                                    QColor(SOURCES_METADATA_FOREGROUND),
                                    QColor(SOURCES_METADATA_ACCENT))
        view.setStyleSheet(sources_metadata_stylesheet(font, "QTextEdit#pathHexMetadata"))
        view.setPlainText(metadata_text)
        view.moveCursor(QTextCursor.MoveOperation.Start)
        root.addWidget(view, 1)
        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        root.addWidget(close)


class HexScanThread(QThread):
    """Cancellable directory inventory using the existing bounded scanner."""
    resultReady = pyqtSignal(object)
    failed = pyqtSignal(str)
    progress = pyqtSignal(int, int)
    cancelled = pyqtSignal()

    def __init__(self, path: str, recursive: bool, parent=None):
        super().__init__(parent)
        self.path = path
        self.recursive = recursive
        self._cancel = threading.Event()

    @property
    def cancel_requested(self):
        return self._cancel.is_set()

    def request_cancel(self):
        self._cancel.set()

    def run(self):
        try:
            snap = scan_folder(
                self.path, recursive=self.recursive,
                cancelled=self._cancel.is_set,
                progress=lambda files, dirs: self.progress.emit(int(files), int(dirs)),
            )
            if self._cancel.is_set() or snap.cancelled:
                self.cancelled.emit()
            else:
                self.resultReady.emit(snap)
        except Exception as exc:
            if self._cancel.is_set():
                self.cancelled.emit()
            else:
                self.failed.emit(f"{type(exc).__name__}: {exc}")


class PathHexPage(QWidget):
    """Path-targeted file inventory + Hex Content; no separate target chooser."""

    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.target_path = ""
        self.snapshot: FileSnapshot | None = None
        self.source: ByteSource | None = None
        self.loaded_path = ""
        self.error_text = ""
        self.selected_key: str | None = None
        self.visible_records: list[FileRecord] = []
        self.last_recursive = False
        self._scanning = False
        self._scan_worker: HexScanThread | None = None
        self._scan_target_signature = None
        self._rendering = False
        settings = owner.settings
        try:
            self.bytes_per_row = int(settings.value("hex/bytes_per_row", 16) or 16)
        except (ValueError, TypeError):
            self.bytes_per_row = 16
        if self.bytes_per_row not in (8, 16, 32):
            self.bytes_per_row = 16
        self.colour_mode = str(settings.value("hex/colour_mode", "off") or "off")
        if self.colour_mode not in {mode for _, mode in COLOUR_MODES}:
            self.colour_mode = "off"
        self.show_offset = _checked(settings.value("hex/show_offset", "true"))
        self.show_ascii = _checked(settings.value("hex/show_ascii", "true"))
        self.sort_column = str(settings.value("hex/sort_column", "name") or "name")
        if self.sort_column not in {c[0] for c in HEX_COLUMNS}:
            self.sort_column = "name"
        self.sort_desc = _checked(settings.value("hex/sort_desc", "false"), False)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)
        actions = QHBoxLayout()
        label = QLabel("Actions:")
        font = label.font(); font.setBold(True); label.setFont(font)
        actions.addWidget(label)
        self.inspect_btn = QPushButton("Inspect Hex")
        self.inspect_btn.clicked.connect(self.inspect_hex)
        actions.addWidget(self.inspect_btn)
        self.metadata_btn = QPushButton("Metadata...")
        self.metadata_btn.setToolTip("Inspect the selected inventory file's metadata (F4).")
        self.metadata_btn.clicked.connect(self.show_metadata)
        actions.addWidget(self.metadata_btn)
        actions.addStretch(1)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setVisible(False)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(owner.stop_operation)
        actions.addWidget(self.stop_btn)
        root.addLayout(actions)

        filters = QHBoxLayout()
        search_label = QLabel("Search:")
        sf = search_label.font(); sf.setBold(True); search_label.setFont(sf)
        filters.addWidget(search_label)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search current Hex inventory...")
        self.search.setMaximumWidth(340)
        self.search.setText(str(settings.value("hex/search", "") or ""))
        self.search.textChanged.connect(self._on_search)
        filters.addWidget(self.search)
        size_label = QLabel("Size:")
        f = size_label.font(); f.setBold(True); size_label.setFont(f)
        filters.addWidget(size_label)
        self.size_filter = QComboBox()
        self.size_filter.addItems(SIZE_FILTERS)
        self.size_filter.setMinimumWidth(150)
        stored_filter = str(settings.value("hex/size_filter", "All Files") or "All Files")
        self.size_filter.setCurrentText(stored_filter if stored_filter in SIZE_FILTERS else "All Files")
        self.size_filter.currentTextChanged.connect(self._on_size_filter)
        filters.addWidget(self.size_filter)
        self.filter_status = QLabel("")
        ff = self.filter_status.font(); ff.setItalic(True); self.filter_status.setFont(ff)
        filters.addWidget(self.filter_status)
        filters.addStretch(1)
        root.addLayout(filters)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        root.addWidget(self.splitter, 1)
        self.table = QTableWidget(0, len(HEX_COLUMNS))
        self.table.setHorizontalHeaderLabels([c[1] for c in HEX_COLUMNS])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked)
        self.table.horizontalHeader().sectionResized.connect(self._save_column_widths)
        stored_widths = settings.value("hex/column_widths", [])
        for i, (_key, _name, width, _align, _visible) in enumerate(HEX_COLUMNS):
            if isinstance(stored_widths, list) and i < len(stored_widths):
                try: width = int(stored_widths[i])
                except (ValueError, TypeError): pass
            self.table.setColumnWidth(i, width)
        self.column_visibility = ColumnVisibilityController(self.table, HEX_COLUMNS, self.set_status)
        key = "hex/hidden_columns"
        if settings.contains(key):
            hidden = settings.value(key, [])
            hidden = [hidden] if isinstance(hidden, str) and hidden else (hidden or [])
        else:
            hidden = [cid for cid, _name, _width, _align, visible in HEX_COLUMNS if not visible]
        self.column_visibility.apply_hidden(hidden)
        self.column_visibility.set_changed_callback(lambda hidden: settings.setValue(key, list(hidden)))
        self.splitter.addWidget(self.table)

        self.details_panel = QWidget()
        right = QVBoxLayout(self.details_panel)
        right.setContentsMargins(8, 0, 0, 0)
        heading = QLabel("Hex Content")
        f = heading.font(); f.setBold(True); f.setPointSize(max(f.pointSize(), 11)); heading.setFont(f)
        right.addWidget(heading)
        self.hex_view = HexView(self.details_panel)
        self.hex_view.setObjectName("pathHexContent")
        self.hex_view.set_bytes_per_row(self.bytes_per_row)
        self.hex_view.set_text_colour_mode(self.colour_mode)
        self.hex_view.set_show_offset(self.show_offset)
        self.hex_view.set_show_ascii(self.show_ascii)
        self.hex_view.set_show_column_identifiers(False)
        self.hex_view.readError.connect(self._read_error)
        right.addWidget(self.hex_view, 1)
        self.splitter.addWidget(self.details_panel)
        saved_sizes = settings.value("hex/splitter_sizes")
        if isinstance(saved_sizes, list) and len(saved_sizes) == 2:
            try: self.splitter.setSizes([int(x) for x in saved_sizes])
            except (TypeError, ValueError): self.splitter.setSizes([480, 700])
        else:
            self.splitter.setSizes([480, 700])
        self.splitter.splitterMoved.connect(lambda *_: settings.setValue("hex/splitter_sizes", self.splitter.sizes()))

        self.status_lbl = TabStatusLabel("Ready — choose a file or folder, then Inspect Hex.")
        root.addWidget(self.status_lbl)
        self.apply_appearance()
        self._sync_actions()

    def set_status(self, message):
        self.status_lbl.setText(str(message))

    def _sync_actions(self):
        kind = self.owner.identity.object_type if self.owner.identity else None
        self.inspect_btn.setEnabled(bool(kind in ("File", "Directory")) and not self._scanning
                                    and self.owner._worker is None)
        self.metadata_btn.setEnabled(self.source is not None and not self.error_text and not self._scanning)

    @staticmethod
    def _record_for_file(path: str) -> FileRecord:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Hex inspection requires an ordinary regular file; symbolic links are not followed.")
        name = Path(path).name
        return FileRecord(path=path, name=name,
                          extension=Path(name).suffix.lower().lstrip(".") or "—",
                          size=st.st_size, modified_ns=st.st_mtime_ns,
                          permissions=stat.filemode(st.st_mode),
                          inode=st.st_ino, device=st.st_dev, mode=st.st_mode)

    def target_changed(self, path: str, identity=None):
        """New Path Inspector target invalidates all prior Hex inventory/bytes."""
        self.release_source()
        self.target_path = str(path or "")
        self.snapshot = None
        self.visible_records = []
        self.selected_key = None
        self.error_text = ""
        self.last_recursive = False
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        self.table.clearSelection()
        self.table.blockSignals(False)
        self.filter_status.setText("")
        if not path:
            self.set_status("Ready — choose a file or folder, then Inspect Hex.")
        elif identity is not None and identity.object_type not in ("File", "Directory"):
            self.set_status("Hex inventories regular files. Choose a file or directory; symbolic links are not followed.")
        else:
            self.set_status("Target selected. Use Inspect Hex to inventory regular files in this target.")
        self._sync_actions()

    def activate(self):
        """Switching tabs does not start an unrequested inventory operation."""
        if self.source is not None:
            try:
                self.source.verify_unchanged()
            except (OSError, ValueError, SourceChangedError) as exc:
                self._invalidate(str(exc))
        self._sync_actions()

    def inspect_hex(self):
        """One inventory action; choose the directory scope before scanning."""
        if self._scanning or not self.owner.identity or not self.target_path:
            return
        if self.owner.identity.object_type == "File":
            self._scan(recursive=False)
            return
        if self.owner.identity.object_type != "Directory":
            self.set_status("Hex requires a regular file or directory target.")
            return
        answer = QMessageBox.question(
            self, "File Folder Scan",
            "Include subdirectories?\n\nYes scans recursively inside the selected directory tree, "
            "never follows symbolic links and stays on the starting device.\n\n"
            "No scans only the selected directory.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Cancel:
            return
        self._scan(recursive=(answer == QMessageBox.StandardButton.Yes))

    @staticmethod
    def _target_signature(path: str, kind: str):
        st = os.lstat(path)
        identity = (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))
        if kind == "File":
            return identity + (st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        return identity

    def _commit_snapshot(self, snap: FileSnapshot, recursive: bool):
        """Publish only a completed/limited scan; never publish cancelled rows."""
        self.snapshot = snap
        self.last_recursive = bool(recursive and self.owner.identity.object_type == "Directory")
        self.selected_key = None
        self.error_text = ""
        self.release_source()
        self._render()
        extras = []
        if snap.limited: extras.append("scan limit reached — partial inventory")
        if snap.inaccessible: extras.append(f"{snap.inaccessible:,} inaccessible")
        if snap.vanished: extras.append(f"{snap.vanished:,} vanished")
        if not self.error_text:
            self.set_status(f"{len(snap.records):,} files inventoried; {snap.directories:,} directories visited; "
                            + ("recursive" if self.last_recursive else "selected target only")
                            + ("; " + "; ".join(extras) if extras else ""))

    def _scan(self, recursive: bool):
        """Inspect selected Path target, using a worker for directory inventory."""
        if (self._scanning or self.owner._worker is not None
                or not self.owner.identity or not self.target_path):
            return
        kind = self.owner.identity.object_type
        if kind not in ("File", "Directory"):
            self.set_status("Hex requires a regular file or directory target.")
            return
        if kind == "File":
            # Preserve the immediate, single-row file inventory behaviour.
            try:
                record = self._record_for_file(self.target_path)
                snap = FileSnapshot(self.target_path, False, datetime.now().astimezone(),
                                    (record,), 0, 0, 0, 0, False, False)
                self._commit_snapshot(snap, False)
            except (OSError, ValueError) as exc:
                self._scan_error(str(exc))
            return

        try:
            signature = self._target_signature(self.target_path, kind)
            worker = HexScanThread(self.target_path, recursive, self)
        except (OSError, ValueError) as exc:
            self._scan_error(str(exc))
            return
        self._scan_worker = worker
        self._scan_target_signature = signature
        self._scanning = True
        worker.progress.connect(lambda files, dirs: self._scan_progress(worker, files, dirs))
        worker.resultReady.connect(lambda snap: self._scan_result(worker, snap))
        worker.failed.connect(lambda message: self._scan_failed(worker, message))
        worker.cancelled.connect(lambda: self._scan_cancelled(worker))
        worker.finished.connect(lambda: self._scan_finished(worker))
        self.owner.choose_btn.setEnabled(False)
        self.owner.refresh_btn.setEnabled(False)
        self._sync_actions()
        self.owner._update_clear_path_control()
        self.owner._sync_all_actions()
        self.owner._sync_stop_controls()
        self.set_status("Hex inventory running…")
        worker.start()

    def _scan_progress(self, worker, files: int, dirs: int):
        if worker is self._scan_worker and not worker.cancel_requested:
            self.set_status(f"Hex inventory… {files:,} files in {dirs:,} directories visited.")

    def _scan_result(self, worker, snap: FileSnapshot):
        if worker is not self._scan_worker or worker.cancel_requested or snap.cancelled:
            return
        try:
            current = self._target_signature(worker.path, "Directory")
        except OSError:
            current = None
        if (self.target_path != worker.path or current != self._scan_target_signature):
            self.set_status("Discarded Hex inventory: selected target changed during inspection.")
            return
        self._commit_snapshot(snap, worker.recursive)

    def _scan_failed(self, worker, message: str):
        if worker is self._scan_worker:
            self._scan_error(message)

    def _scan_error(self, message: str):
        self.set_status(f"Hex inventory failed: {message}")
        QMessageBox.warning(self, "Inspect Hex — Path Inspector", message)
        # A failed scan preserves its previous completed inventory.
        if self.source is not None:
            try:
                self.source.verify_unchanged()
            except (OSError, ValueError, SourceChangedError) as stale:
                self._invalidate(str(stale))

    def _scan_cancelled(self, worker):
        if worker is self._scan_worker:
            self.set_status("Hex inspection cancelled; previous inventory preserved.")

    @property
    def cancel_requested(self):
        return bool(self._scan_worker and self._scan_worker.cancel_requested)

    def request_cancel(self):
        if self._scan_worker is not None:
            self._scan_worker.request_cancel()
            self.set_status("Stopping Hex inventory…")

    def _scan_finished(self, worker):
        if worker is not self._scan_worker:
            return
        self._scan_worker = None
        self._scan_target_signature = None
        self._scanning = False
        worker.deleteLater()
        self.owner.choose_btn.setEnabled(True)
        self.owner.refresh_btn.setEnabled(True)
        self._sync_actions()
        self.owner._update_clear_path_control()
        self.owner._sync_all_actions()
        self.owner._sync_stop_controls()

    def shutdown_scan(self):
        """Prevent destruction of a live directory scan thread on applet exit."""
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.request_cancel()
            self._scan_worker.wait()

    def refresh_target(self, identity=None):
        """Global Refresh reapplies the last explicit Hex inspection scope."""
        if not self.target_path:
            return
        if self.snapshot is None:
            self.inspect_hex()
        else:
            self._scan(self.last_recursive)

    def _display(self, record: FileRecord):
        return {"name": record.name, "extension": record.extension,
                "size": human_size(record.size), "modified": record.modified,
                "path": record.path, "permissions": record.permissions, "inode": record.inode}

    def _filter_records(self) -> list[FileRecord]:
        if self.snapshot is None:
            return []
        q = self.search.text().strip().casefold()
        choice = self.size_filter.currentText()
        mib = 1024 * 1024
        result = []
        for record in self.snapshot.records:
            if choice == "Empty Files" and record.size != 0: continue
            if choice == "Under 1 MiB" and record.size >= mib: continue
            if choice == "1 MiB to 100 MiB" and not mib <= record.size <= 100 * mib: continue
            if choice == "Over 100 MiB" and record.size <= 100 * mib: continue
            if q and q not in f"{record.name} {record.extension} {record.path}".casefold(): continue
            result.append(record)
        def key(record):
            if self.sort_column == "size": return record.size
            if self.sort_column == "modified": return record.modified_ns
            if self.sort_column == "inode": return record.inode
            return str(self._display(record).get(self.sort_column, "")).casefold()
        return sorted(result, key=key, reverse=self.sort_desc)

    def _render(self):
        visible = self._filter_records()
        self.visible_records = visible
        current = self.selected_key
        selected = next((i for i, rec in enumerate(visible) if rec.path == current), 0) if visible else -1
        self._rendering = True
        self.table.blockSignals(True)
        try:
            self.table.setRowCount(len(visible))
            for r, record in enumerate(visible):
                values = self._display(record)
                for c, (key, _label, _width, align, _visible) in enumerate(HEX_COLUMNS):
                    value = values[key]
                    item = NumericTableWidgetItem(str(value), record.size if key == "size" else record.inode) if key in ("size", "inode") else QTableWidgetItem(str(value))
                    item.setTextAlignment((Qt.AlignmentFlag.AlignRight if align == "right" else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter)
                    if c == 0: item.setData(Qt.ItemDataRole.UserRole, record)
                    self.table.setItem(r, c, item)
            if visible:
                self.table.setCurrentCell(selected, 0)
                self.table.selectRow(selected)
            else:
                self.table.clearSelection()
                self.table.setCurrentCell(-1, -1)
        finally:
            self.table.blockSignals(False)
            self._rendering = False
        if visible:
            self.selected_key = visible[selected].path
            self._show_record(visible[selected])
        else:
            self.selected_key = None
            self.error_text = ""
            self.release_source()
        self.filter_status.setText(f"Showing {len(visible):,} of {len(self.snapshot.records):,}" if self.snapshot and len(visible) != len(self.snapshot.records) else "")
        self._sync_actions()

    def current_record(self) -> FileRecord | None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self.visible_records):
            return None
        item = self.table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item is not None else None

    def _on_selection_changed(self):
        if self._rendering or self.table.signalsBlocked():
            return
        record = self.current_record()
        self.selected_key = record.path if record else None
        if record is None:
            self.error_text = ""
            self.release_source()
        else:
            self._show_record(record)
        self._sync_actions()

    def _on_search(self, value):
        self.owner.settings.setValue("hex/search", value)
        self._render()

    def _on_size_filter(self, value):
        self.owner.settings.setValue("hex/size_filter", value)
        self._render()

    def _on_header_clicked(self, index):
        if not 0 <= index < len(HEX_COLUMNS):
            return
        new_column = HEX_COLUMNS[index][0]
        self.sort_desc = not self.sort_desc if self.sort_column == new_column else False
        self.sort_column = new_column
        self.owner.settings.setValue("hex/sort_column", new_column)
        self.owner.settings.setValue("hex/sort_desc", self.sort_desc)
        self._render()

    def _save_column_widths(self, *_):
        if self._rendering:
            return
        self.owner.settings.setValue("hex/column_widths", [self.table.columnWidth(c) for c in range(self.table.columnCount())])

    def release_source(self):
        self.hex_view.set_source(None)
        if self.source is not None:
            self.source.close()
        self.source = None
        self.loaded_path = ""
        self._sync_actions()

    def _show_record(self, record: FileRecord):
        if self.source is not None and self.loaded_path == record.path:
            try:
                self.source.verify_unchanged()
                self.error_text = ""
                return
            except (OSError, ValueError, SourceChangedError):
                pass
        self.release_source()
        opened = None
        try:
            before = os.stat(record.path, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (record.device, record.inode, record.size, record.modified_ns):
                raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
            opened = ByteSource(record.path)
            if opened.snapshot.identity_tuple() != (record.device, record.inode, record.size, record.modified_ns):
                raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
            opened.verify_unchanged()
            self.source = opened
            self.loaded_path = record.path
            self.error_text = ""
            self.hex_view.set_source(opened)
            self.set_status(f"Hex content: {record.path} — {opened.size:,} bytes (ordinary read-only).")
        except (OSError, ValueError, SourceChangedError) as exc:
            if opened is not None: opened.close()
            self._invalidate(str(exc))
        self._sync_actions()

    def _invalidate(self, text):
        self.release_source()
        self.error_text = str(text)
        self.set_status(f"Hex content unavailable: {text}. Use Inspect Hex to refresh this inventory.")
        self._sync_actions()

    def _read_error(self, text):
        self._invalidate(text)

    def show_metadata(self):
        record = self.current_record()
        if record is None or self.source is None or self.error_text:
            return
        try:
            self.source.verify_unchanged()
            fd_stat = os.fstat(self.source.fileno())
            lines = [
                "--- FILE ---",
                f"Name: {_safe_text(record.name)}",
                f"Path: {_safe_text(record.path)}",
                f"Size: {self.source.size:,} bytes ({human_size(self.source.size)})",
                f"Modified: {_safe_text(datetime.fromtimestamp(fd_stat.st_mtime).astimezone().isoformat(timespec='seconds'))}",
                f"Permissions: {stat.filemode(fd_stat.st_mode)}",
                f"Inode: {fd_stat.st_ino}",
                "", "--- SOURCE ---",
                "Inventory: Path Inspector target (explicit Inspect Hex)",
                f"Target: {_safe_text(self.target_path)}",
                f"Scope: {'Recursive, starting device only' if self.snapshot and self.snapshot.recursive else 'Selected target only'}",
                "Access: Ordinary (read-only)",
                "Acquisition: Open regular-file descriptor verified against inventory snapshot",
                "", "--- IDENTIFICATION ---",
            ]
            identification = identification_metadata(self.source)
            embedded = embedded_metadata(self.source)
            self.source.verify_unchanged()
            lines.extend(f"{_safe_text(k)}: {_safe_text(v)}" for k, v in identification)
            lines.extend(["", "--- EMBEDDED METADATA ---"])
            lines.extend(f"{_safe_text(k)}: {_safe_text(v)}" for k, v in embedded)
        except (OSError, ValueError, SourceChangedError) as exc:
            self._invalidate(str(exc))
            return
        HexMetadataDialog(self, "\n".join(lines)).exec()

    def export_inventory(self):
        if self.snapshot is None or not self.visible_records:
            QMessageBox.information(self, "Export", "There are no visible Hex inventory records to export.")
            return
        hidden = set(self.column_visibility.hidden_columns())
        columns = [col for col in HEX_COLUMNS if col[0] not in hidden]
        rows = []
        for rec in self.visible_records:
            row = {"name": rec.name, "extension": rec.extension, "size": rec.size,
                   "modified": rec.modified, "path": rec.path,
                   "permissions": rec.permissions, "inode": rec.inode}
            rows.append({key: row[key] for key, *_ in columns})
        snap = self.snapshot
        sections = {"Inspection": (f"Target: {self.target_path}\nMode: Hex\n"
                                   f"Scope: {'recursive' if snap.recursive else 'selected target only'}\n"
                                   f"Acquired: {snap.acquired_at.isoformat()}\nSymlinks followed: No")}
        path = export_records_dialog(
            self, "Path Inspector — Hex", rows, columns=columns, sections=sections,
            protected_sources=self.owner._protected_export_sources(),
        )
        if path is None:
            return
        self.set_status(f"Exported {len(rows):,} visible Hex inventory records to {path}")

    def set_bytes_per_row(self, value):
        if value not in (8, 16, 32): return
        self.bytes_per_row = value
        self.hex_view.set_bytes_per_row(value)
        self.owner.settings.setValue("hex/bytes_per_row", value)

    def set_colour_mode(self, value):
        if value not in {mode for _, mode in COLOUR_MODES}: return
        self.colour_mode = value
        self.hex_view.set_text_colour_mode(value)
        self.owner.settings.setValue("hex/colour_mode", value)

    def set_show_offset(self, enabled):
        self.show_offset = bool(enabled)
        self.hex_view.set_show_offset(self.show_offset)
        self.owner.settings.setValue("hex/show_offset", self.show_offset)

    def set_show_ascii(self, enabled):
        self.show_ascii = bool(enabled)
        self.hex_view.set_show_ascii(self.show_ascii)
        self.owner.settings.setValue("hex/show_ascii", self.show_ascii)

    def apply_appearance(self):
        self.hex_view.set_display_font(self.owner._metadata_font)
        self.hex_view.set_metadata_palette(self.owner._text_bg, self.owner._text_fg,
                                           self.owner._key_color.name(), self.owner._value_color.name())

    def set_status_colors(self, background, foreground):
        self.status_lbl.set_status_colors(background, foreground)

    def closeEvent(self, event):
        self.shutdown_scan()
        self.release_source()
        super().closeEvent(event)
