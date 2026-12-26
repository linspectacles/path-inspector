#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import os
import stat as statmod
import threading
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from PyQt6.QtCore import QSettings, Qt, QThread, pyqtSignal, QUrl
from PyQt6.QtGui import QColor, QFont, QIcon, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QDialogButtonBox, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPushButton, QSpinBox, QSplitter,
    QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
    QInputDialog,
)

from ._support import (
    ColumnVisibilityController, MetadataHighlighter, NumericTableWidgetItem,
    STANDALONE_STYLESHEET, apply_metadata_font, export_records_dialog,
    metadata_font_qss, TabStatusLabel, sources_metadata_stylesheet,
)
from .selinux_context import check_selinux_context
from .hex_page import PathHexPage, COLOUR_MODES
from .path_data import (
    AccessRecord, IntegrityRecord, TargetIdentity, UsageNode, UsageSnapshot,
    evaluate_dac, extract_strings, find_hard_links, format_bytes, inspect_access,
    inspect_identity, inspect_integrity, read_xattrs, scan_access, scan_integrity,
    scan_usage,
)

APPLET_ID = "linspectacles-path-inspector"
APPLET_NAME = "Path Inspector"
APPLET_VERSION = "0.3.0"
APPLET_AUTHOR = "brunonlinespace"
APPLET_EDITOR = "brunonlinespace"
APPLET_PUBLISHER = "brunonlinespace"
APPLET_ORGANIZATION_ID = "linspectacles"
APPLET_ORGANIZATION_URL = "https://github.com/linspectacles/"
APPLET_REPOSITORY = "https://github.com/linspectacles/path-inspector"
MODES = ("access", "integrity", "usage")
MODE_TITLES = {"access": "Access", "integrity": "Integrity", "usage": "Usage", "hex": "Hex"}
ALL_TABS = MODES + ("hex",)

COLUMNS = {
    "access": [
        ("path", "Path", 300, "left", True),
        ("object_type", "Type", 120, "left", True),
        ("owner", "Owner", 135, "left", True),
        ("group", "Group", 135, "left", True),
        ("mode", "Mode", 115, "left", True),
        ("acl", "POSIX ACL", 210, "left", True),
        ("selinux", "SELinux Context", 230, "left", True),
        ("capabilities", "Capabilities", 210, "left", False),
        ("dac_access", "DAC Access", 130, "left", True),
        ("uid", "UID", 80, "right", False),
        ("gid", "GID", 80, "right", False),
        ("inode", "Inode", 120, "right", False),
        ("hard_link_count", "Hard Links", 95, "right", False),
    ],
    "integrity": [
        ("path", "Path", 300, "left", True),
        ("object_type", "Type", 120, "left", True),
        ("sha256", "SHA-256", 290, "left", True),
        ("elf_type", "ELF Type", 130, "left", True),
        ("architecture", "Architecture", 115, "left", True),
        ("package_owner", "Package Owner", 180, "left", True),
        ("package_verification", "Verification", 145, "left", True),
        ("apparent_bytes", "Size", 120, "right", True),
        ("build_id", "Build ID", 260, "left", False),
        ("xattr_count", "xattrs", 80, "right", False),
        ("capabilities", "Capabilities", 190, "left", False),
        ("selinux", "SELinux Context", 220, "left", False),
        ("inode", "Inode", 120, "right", False),
        ("hard_link_count", "Hard Links", 95, "right", False),
    ],
    "usage": [
        ("name", "Name", 220, "left", True),
        ("object_type", "Type", 120, "left", True),
        ("recursive_apparent_bytes", "Apparent Size", 135, "right", True),
        ("recursive_allocated_bytes", "Allocated Size", 135, "right", True),
        ("percent_parent", "% of Parent", 110, "right", True),
        ("files", "Files", 90, "right", True),
        ("directories", "Directories", 95, "right", True),
        ("path", "Path", 300, "left", True),
        ("symlinks", "Symlinks", 90, "right", False),
        ("other", "Other", 80, "right", False),
        ("inaccessible", "Inaccessible", 100, "right", False),
        ("vanished", "Vanished", 90, "right", False),
        ("hard_link_duplicates", "Hard-link Duplicates", 140, "right", False),
        ("inode", "Inode", 120, "right", False),
    ],
}

DEFAULT_SORT = {
    "access": ("path", False),
    "integrity": ("path", False),
    "usage": ("recursive_allocated_bytes", True),
}
NUMERIC_FIELDS = {
    "uid", "gid", "inode", "hard_link_count", "apparent_bytes", "xattr_count",
    "recursive_apparent_bytes", "recursive_allocated_bytes", "percent_parent",
    "files", "directories", "symlinks", "other", "inaccessible", "vanished",
    "hard_link_duplicates",
}


def _integrity_target_signature(path: str, recursive: bool) -> tuple[int, ...]:
    """Capture target identity at operation start, not only its pathname.

    A recursive root may gain/remove entries during scanning; such directory
    timestamp changes do not mean its inode was replaced. Per-file snapshots
    in scan_integrity handle modified entries separately.
    """
    st = os.lstat(path)
    common = (st.st_dev, st.st_ino, statmod.S_IFMT(st.st_mode))
    if recursive:
        return common
    return common + (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class OperationThread(QThread):
    resultReady = pyqtSignal(object)
    failed = pyqtSignal(str)
    progress = pyqtSignal(int, str)
    cancelled = pyqtSignal()

    def __init__(self, operation: Callable[..., Any], parent=None):
        super().__init__(parent)
        self.operation = operation
        self._cancel = threading.Event()

    def request_cancel(self):
        self._cancel.set()

    @property
    def cancel_requested(self):
        return self._cancel.is_set()

    def run(self):
        try:
            result = self.operation(
                cancel=self._cancel.is_set,
                progress=lambda count, path: self.progress.emit(int(count), str(path)),
            )
            if self._cancel.is_set():
                self.cancelled.emit()
            else:
                self.resultReady.emit(result)
        except InterruptedError:
            self.cancelled.emit()
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class ChooseTargetDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.choice = ""
        self.setWindowTitle("Choose Target — Path Inspector")
        self.resize(420, 160)
        root = QVBoxLayout(self)
        text = QLabel("Choose the filesystem object to inspect. A file and a directory are both valid Path Inspector targets.")
        text.setWordWrap(True); root.addWidget(text)
        row = QHBoxLayout(); row.addStretch(1)
        file_btn = QPushButton("File…"); dir_btn = QPushButton("Folder…")
        file_btn.clicked.connect(lambda: self._pick("file")); dir_btn.clicked.connect(lambda: self._pick("folder"))
        row.addWidget(file_btn); row.addWidget(dir_btn); row.addStretch(1); root.addLayout(row)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel); buttons.rejected.connect(self.reject); root.addWidget(buttons)

    def _pick(self, kind):
        start = self.parent().target_path if getattr(self.parent(), "target_path", "") else str(Path.home())
        if kind == "file":
            value, _ = QFileDialog.getOpenFileName(None, "Choose file", start)
        else:
            value = QFileDialog.getExistingDirectory(None, "Choose folder", start)
        if value:
            self.choice = value
            self.accept()


class SimpleTableDialog(QDialog):
    def __init__(self, owner, title: str, heading: str, columns: list[str], rows: list[list[Any]], width=900, height=600):
        super().__init__(owner)
        self.setWindowTitle(title); self.resize(width, height)
        root = QVBoxLayout(self)
        label = QLabel(heading); label.setWordWrap(True); root.addWidget(label)
        search = QLineEdit(); search.setPlaceholderText("Search..."); root.addWidget(search)
        table = QTableWidget(0, len(columns)); table.setHorizontalHeaderLabels(columns)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); table.verticalHeader().setVisible(False)
        for i in range(len(columns)): table.horizontalHeader().setSectionResizeMode(i, QHeaderView.ResizeMode.Interactive)
        if columns: table.horizontalHeader().setSectionResizeMode(len(columns)-1, QHeaderView.ResizeMode.Stretch)
        root.addWidget(table, 1)
        def render(text=""):
            q = text.strip().lower(); visible = [r for r in rows if not q or q in " ".join(str(v) for v in r).lower()]
            table.setSortingEnabled(False); table.setRowCount(len(visible))
            for rr, row in enumerate(visible):
                for cc, value in enumerate(row):
                    table.setItem(rr, cc, QTableWidgetItem(str(value)))
            table.setSortingEnabled(True)
        search.textChanged.connect(render); render()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


class TextResultDialog(QDialog):
    def __init__(self, owner, title: str, heading: str, text: str, width=900, height=650):
        super().__init__(owner); self.setWindowTitle(title); self.resize(width, height)
        root=QVBoxLayout(self); label=QLabel(heading); label.setWordWrap(True); root.addWidget(label)
        view=QTextEdit(); view.setReadOnly(True); view.setPlainText(text); view.setFont(owner._metadata_font); view.document().setDefaultFont(owner._metadata_font); root.addWidget(view,1)
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


class SELinuxContextCheckDialog(QDialog):
    """Selected-target result ported from SELinux's File Context Check dialog.

    Path Inspector already owns target selection. This dialog never changes the
    inspected path, requests privileges or modifies SELinux labels.
    """

    def __init__(self, owner, record):
        super().__init__(owner)
        self.setWindowTitle("SELinux File Context Check — Path Inspector")
        self.resize(760, 440)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)
        note = QLabel(
            "Compare the selected target's current SELinux context with the context "
            "expected by the active policy. This check is read-only; no file labels are changed."
        )
        note.setWordWrap(True)
        root.addWidget(note)

        canvas = QTextEdit()
        canvas.setReadOnly(True)
        canvas.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        canvas.setFont(owner._metadata_font)
        canvas.document().setDefaultFont(owner._metadata_font)
        canvas.setCurrentFont(owner._metadata_font)
        canvas.setStyleSheet(
            "QTextEdit { " + metadata_font_qss(owner._metadata_font) +
            " background-color: #151719; color: #dcdcdc; border: 1px solid #333333; }"
        )
        root.addWidget(canvas, 1)

        key_format = QTextCharFormat()
        key_format.setForeground(QColor("#9cdcfe"))
        key_format.setFontWeight(600)
        value_format = QTextCharFormat()
        value_format.setForeground(QColor("#dcdcdc"))
        fields = [
            ("Path", record["path"]),
            ("Actual Context", record["actual_context"]),
            ("Expected Context", record["expected_context"]),
            ("Result", record["result"]),
        ]
        if record.get("actual_note"):
            fields.append(("Actual Context Note", record["actual_note"]))
        if record.get("expected_note"):
            fields.append(("Expected Context Note", record["expected_note"]))
        fields.append(("Inspection", "Read-only; no file labels were changed."))
        cursor = canvas.textCursor()
        for label, value in fields:
            cursor.insertText(f"{label}: ", key_format)
            cursor.insertText(f"{value}\n", value_format)
        canvas.setTextCursor(cursor)
        canvas.moveCursor(QTextCursor.MoveOperation.Start)
        canvas.verticalScrollBar().setValue(0)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)


class VerifyContentsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner); self.setWindowTitle("Verify Contents — Path Inspector"); self.resize(470,220)
        root=QVBoxLayout(self); lab=QLabel("Verify the selected directory contents recursively. Symlinks are not followed and traversal stays on the starting device."); lab.setWordWrap(True); root.addWidget(lab)
        self.hash_box=QCheckBox("Calculate SHA-256 for regular files"); self.hash_box.setChecked(True); root.addWidget(self.hash_box)
        self.package_box=QCheckBox("Check package ownership and stored package digest where available"); self.package_box.setChecked(bool(owner.settings.value("integrity_recursive_package", False, type=bool))); root.addWidget(self.package_box)
        warn=QLabel("Package verification can be substantially slower on large trees and remains target-tree scoped; it does not perform an installed-package integrity inventory."); warn.setWordWrap(True); root.addWidget(warn)
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok|QDialogButtonBox.StandardButton.Cancel); buttons.accepted.connect(self.accept); buttons.rejected.connect(self.reject); root.addWidget(buttons)


def _sources_canvas(owner):
    """Canonical LinSpectacles Sources presentation, following Interrupts/D-Bus."""
    widget = QTextEdit()
    widget.setReadOnly(True)
    widget.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    font = getattr(owner, "_metadata_font", None)
    if font is not None:
        widget.setFont(font)
        widget.document().setDefaultFont(font)
        widget.setCurrentFont(font)
    widget.setStyleSheet(sources_metadata_stylesheet(font or widget.font()))
    return widget


def _populate_sources(widget):
    """Source/provenance text only; never triggers inspection or data acquisition."""
    heading_format = QTextCharFormat()
    heading_format.setForeground(QColor("#9cdcfe"))
    heading_format.setFontWeight(600)
    value_format = QTextCharFormat()
    value_format.setForeground(QColor("#dcdcdc"))
    groups = [
        ("Shared Target Identity", [
            "lstat(2): path/type, st_dev, st_ino, mode, UID/GID, st_size, st_blocks, st_nlink.",
        ]),
        ("Access", [
            "POSIX mode and system.posix_acl_access; security.selinux and security.capability xattrs; local passwd/group databases for account lookup.",
            "DAC/ACL results are calculated evidence, not an SELinux policy decision.",
            "SELinux File Context Check (explicit): ls -Zd -- <path> for the actual label and matchpathcon -n <path> for the policy-expected label.",
        ]),
        ("Integrity", [
            "File bytes for SHA-256, direct ELF parsing, xattrs, inode/link identity, and target-scoped read-only RPM/dpkg package metadata where available.",
            "No global package audit and no network reputation service.",
        ]),
        ("Hex", [
            "Beespector read-only ByteSource and virtualised HexView inspect regular files inventoried from the selected Path Inspector target.",
            "Inspect Hex is the single inventory action: selected files produce one row, and directory targets prompt whether to include subdirectories (Yes/No/Cancel, default No). Directory scans never follow symbolic links or cross devices.",
            "Selecting an inventory row immediately displays its hex content; files are verified against their inventory snapshot before reading.",
            "ByteSource uses O_RDONLY with defensive nonblocking opening and source-identity checks before and after non-empty reads.",
            "F4: Metadata... inspects the currently selected inventory file for likely file signatures and bounded embedded metadata: PNG, JPEG, GIF, ELF, PE, SQLite, RIFF/WAV, PDF and ZIP-family.",
            "ZIP central-directory inspection is bounded to 20,000 entries and 8 MiB; no archive contents are extracted.",
            "The hex canvas supports 8/16/32 bytes per row, LinSpectacles Metadata/Character Classes/Detected Strings colours, and optional Offset/ASCII columns.",
            "A signature is a likely file-format match, not cryptographic trust, authenticity or complete format validation.",
        ]),
        ("Usage", [
            "scandir/lstat, st_size and st_blocks.",
            "Allocated totals deduplicate repeated hard-linked regular-file inodes within a scan.",
            "Shared extents, compression, reflinks and deduplication can prevent generic stat metadata from representing unique physical-media use exactly.",
        ]),
        ("Recursive Safety", [
            "Every recursive operation is explicit, stays on the selected starting device, and never follows symlinks.",
        ]),
        ("Not Baobab", [
            "No treemap/ring view, Devices & Locations browser, remote-folder browser, cleanup/Trash action, filesystem capacity dashboard or whole-machine space exploration.",
        ]),
        ("Not Installed Software Integrity", [
            "Package evidence is requested only for the selected target or explicitly selected directory contents; Path Inspector does not inventory all modified/missing package files.",
        ]),
        ("Not SELinux Inspector", [
            "A selected target can be checked against its policy-expected SELinux label; Path Inspector does not enumerate SELinux policy, booleans, AVC history, domains, types or global labeling state.",
        ]),
        ("Read-only", [
            "No chmod/chown/setfacl/restorecon, package repair, deletion, quarantine, editing or target mutation.",
        ]),
    ]
    widget.clear()
    cursor = widget.textCursor()
    cursor.movePosition(QTextCursor.MoveOperation.End)
    for heading, lines in groups:
        if cursor.position() > 0:
            cursor.insertText("\n", value_format)
        cursor.insertText(heading + "\n", heading_format)
        for line in lines:
            cursor.insertText("  " + line + "\n", value_format)
    cursor.movePosition(QTextCursor.MoveOperation.Start)
    widget.setTextCursor(cursor)
    widget.verticalScrollBar().setValue(0)


class PathOptionsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner); self.owner=owner; self.setWindowTitle("Options — Path Inspector"); self.resize(940,700)
        root=QVBoxLayout(self); tabs=QTabWidget(); root.addWidget(tabs,1)

        appearance=QWidget(); al=QVBoxLayout(appearance); al.setContentsMargins(12,12,12,12); al.setSpacing(10)
        h=QLabel("Appearance"); f=h.font(); f.setBold(True); h.setFont(f); al.addWidget(h)
        note=QLabel("F3 shows/hides the active details/Hex Content pane; Ctrl+L changes the inventory/pane layout; F4 opens Hex Metadata...; Ctrl+/ opens Options; Shift+F5 refreshes the active perspective."); note.setWordWrap(True); al.addWidget(note)
        row=QHBoxLayout(); row.addWidget(QLabel("Metadata layout:")); combo=QComboBox(); combo.addItems(["Horizontal","Vertical"]); combo.setCurrentText("Vertical" if owner.details_orientation=="vertical" else "Horizontal"); combo.currentTextChanged.connect(lambda t: owner.set_details_orientation(t.lower(), persist=True)); row.addWidget(combo); row.addStretch(1); al.addLayout(row)
        hex_heading = QLabel("Hex Content")
        f = hex_heading.font(); f.setBold(True); hex_heading.setFont(f)
        al.addWidget(hex_heading)
        byte_row = QHBoxLayout(); byte_row.addWidget(QLabel("Bytes per row:"))
        byte_combo = QComboBox()
        for amount in (8, 16, 32): byte_combo.addItem(str(amount), amount)
        byte_combo.setCurrentIndex(byte_combo.findData(owner.hex_page.bytes_per_row))
        byte_combo.currentIndexChanged.connect(lambda i: owner.hex_page.set_bytes_per_row(byte_combo.itemData(i)))
        byte_row.addWidget(byte_combo); byte_row.addStretch(1); al.addLayout(byte_row)
        colour_row = QHBoxLayout(); colour_row.addWidget(QLabel("Hex colour scheme:"))
        colour_combo = QComboBox()
        for label, key in COLOUR_MODES: colour_combo.addItem(label, key)
        colour_combo.setCurrentIndex(colour_combo.findData(owner.hex_page.colour_mode))
        colour_combo.currentIndexChanged.connect(lambda i: owner.hex_page.set_colour_mode(colour_combo.itemData(i)))
        colour_row.addWidget(colour_combo); colour_row.addStretch(1); al.addLayout(colour_row)
        show_offset = QCheckBox("Show Offset")
        show_offset.setChecked(owner.hex_page.show_offset)
        show_offset.toggled.connect(owner.hex_page.set_show_offset)
        al.addWidget(show_offset)
        show_ascii = QCheckBox("Show ASCII")
        show_ascii.setChecked(owner.hex_page.show_ascii)
        show_ascii.toggled.connect(owner.hex_page.set_show_ascii)
        al.addWidget(show_ascii)
        desc = QLabel("These settings affect Hex Content only. Character Classes colours bytes by ASCII class; Detected Strings highlights printable ASCII runs of four or more bytes.")
        desc.setWordWrap(True); al.addWidget(desc)
        al.addStretch(1); tabs.addTab(appearance,"Appearance")

        behavior=QWidget(); bl=QVBoxLayout(behavior); bl.setContentsMargins(12,12,12,12); bl.setSpacing(10)
        bh=QLabel("Inspection Behaviour"); bf=bh.font(); bf.setBold(True); bh.setFont(bf); bl.addWidget(bh)
        stay=QCheckBox("Recursive operations stay on the starting device"); stay.setChecked(True); stay.setEnabled(False); bl.addWidget(stay)
        symlink=QCheckBox("Follow symbolic links"); symlink.setChecked(False); symlink.setEnabled(False); bl.addWidget(symlink)
        expl=QLabel("These safety boundaries are fixed in 0.0.2: recursive operations never follow symlinks and do not descend onto a different st_dev. Select the resolved target explicitly if you want to inspect a symlink target."); expl.setWordWrap(True); bl.addWidget(expl)
        sr=QHBoxLayout(); sr.addWidget(QLabel("Strings minimum length:")); spin=QSpinBox(); spin.setRange(3,32); spin.setValue(int(owner.settings.value("strings_min",4))); spin.valueChanged.connect(lambda v: owner.settings.setValue("strings_min",int(v))); sr.addWidget(spin); sr.addStretch(1); bl.addLayout(sr)
        mr=QHBoxLayout(); mr.addWidget(QLabel("Strings maximum file bytes (MiB):")); mspin=QSpinBox(); mspin.setRange(1,1024); mspin.setValue(int(owner.settings.value("strings_max_mib",64))); mspin.valueChanged.connect(lambda v: owner.settings.setValue("strings_max_mib",int(v))); mr.addWidget(mspin); mr.addStretch(1); bl.addLayout(mr)
        bl.addStretch(1); tabs.addTab(behavior,"Behaviour")

        sources=QWidget(); sl=QVBoxLayout(sources); sl.setContentsMargins(12,12,12,12); sl.setSpacing(10)
        sh=QLabel("Data Sources"); sf=sh.font(); sf.setBold(True); sf.setPointSize(max(sf.pointSize(),11)); sh.setFont(sf); sl.addWidget(sh)
        sn=QLabel("Linux interfaces and local metadata used by the read-only Path Inspector. Recursive operations are explicit and target-scoped.")
        sn.setWordWrap(True); sl.addWidget(sn)
        self.sources_text=_sources_canvas(owner)
        _populate_sources(self.sources_text)
        sl.addWidget(self.sources_text,1); tabs.addTab(sources,"Sources")

        export_page=QWidget(); el=QVBoxLayout(export_page); el.setContentsMargins(12,12,12,12); el.setSpacing(10)
        eh=QLabel("Export"); ef=eh.font(); ef.setBold(True); eh.setFont(ef); el.addWidget(eh)
        en=QLabel("Export the currently visible completed inventory for Access, Integrity, Usage or Hex. Export writes only to the user-chosen destination; inspecting files does not modify them."); en.setWordWrap(True); el.addWidget(en); el.addStretch(1)
        er=QHBoxLayout(); er.addStretch(1); eb=QPushButton("Export…"); eb.clicked.connect(owner.export_active_mode); eb.setEnabled(True); er.addWidget(eb); el.addLayout(er); tabs.addTab(export_page,"Export")

        about=QWidget(); ab=QVBoxLayout(about); ab.setContentsMargins(24,20,24,18); ab.setSpacing(8)
        icon=QLabel(); icon.setAlignment(Qt.AlignmentFlag.AlignCenter); icon.setFixedSize(112,112); icon_path=Path(__file__).resolve().parent/"icon.png"
        if icon_path.is_file():
            pix=QPixmap(str(icon_path));
            if not pix.isNull(): icon.setPixmap(pix.scaled(112,112,Qt.AspectRatioMode.KeepAspectRatio,Qt.TransformationMode.SmoothTransformation))
        ab.addWidget(icon, alignment=Qt.AlignmentFlag.AlignHCenter)
        name=QLabel("<h2 style='margin:0'>Path Inspector</h2>"); name.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(name)
        ver=QLabel(f"Version {APPLET_VERSION}"); ver.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(ver)
        slogan=QLabel("<b>Expose. Explore. Explain.</b>"); slogan.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(slogan)
        desc=QLabel(
            "Read-only inspection of a chosen filesystem object through Access, Integrity, Usage and Hex perspectives. "
            "The Hex tab inventories regular files within the selected path and displays selected rows through "
            "<a href='https://github.com/brunonlinespace/beespector'>Beespector</a> technology, with F4 file metadata."
        )
        desc.setTextFormat(Qt.TextFormat.RichText)
        desc.setOpenExternalLinks(True)
        desc.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByMouse)
        desc.setWordWrap(True); desc.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(desc)
        details=QLabel(
            "<b>Build:</b> Standalone LinSpectacles applet<br>"
            f"<b>Organisation ID:</b> <a href='{APPLET_ORGANIZATION_URL}'>{APPLET_ORGANIZATION_ID}</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        ); details.setWordWrap(True); details.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction | Qt.TextInteractionFlag.TextSelectableByMouse); details.setOpenExternalLinks(True); details.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(details)
        cr=QLabel("Copyright © 2026 <a href='https://github.com/brunonlinespace'>brunonlinespace</a>"); cr.setOpenExternalLinks(True); cr.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(cr)
        lic=QLabel("Licensed under GNU GPLv3 or later."); lic.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(lic)
        root_dir = Path(__file__).resolve().parent.parent
        readme_url = QUrl.fromLocalFile(str(root_dir / "README.md")).toString()
        license_url = QUrl.fromLocalFile(str(root_dir / "LICENSE")).toString()
        links = QLabel(
            f"<a href='{readme_url}'>README</a> &nbsp;·&nbsp; "
            f"<a href='{license_url}'>License</a> &nbsp;·&nbsp; "
            f"<a href='{APPLET_REPOSITORY}'>Repository</a>"
        )
        links.setOpenExternalLinks(True); links.setAlignment(Qt.AlignmentFlag.AlignCenter); ab.addWidget(links); ab.addStretch(1); tabs.addTab(about,"About")
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)


class PathInspectionPage(QWidget):
    """A real tab page with its own inventory, filters, actions and metadata view.

    The shared controller owns only the selected target, acquisitions and backend
    operations. A tab switch never reconstructs or reparents these widgets.
    """
    def __init__(self, owner: "PathInspectorTab", mode: str):
        super().__init__(owner)
        self.mode = mode
        self.visible_records = []
        self.column_visibility = None
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        actions = QHBoxLayout()
        label = QLabel("Actions:")
        font = label.font(); font.setBold(True); label.setFont(font)
        actions.addWidget(label)
        self.action_buttons = []
        for _ in range(5):
            button = QPushButton("")
            button.setVisible(False)
            actions.addWidget(button)
            self.action_buttons.append(button)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setVisible(False)
        self.stop_btn.clicked.connect(owner.stop_operation)
        actions.addStretch(1)
        actions.addWidget(self.stop_btn)
        root.addLayout(actions)

        filters = QHBoxLayout()
        search_label = QLabel("Search:")
        font = search_label.font(); font.setBold(True); search_label.setFont(font)
        filters.addWidget(search_label)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search current completed snapshot...")
        self.search.setMaximumWidth(340)
        self.search.textChanged.connect(lambda text, m=mode: owner._on_page_search(m, text))
        filters.addWidget(self.search)
        type_label = QLabel("Type:")
        font = type_label.font(); font.setBold(True); type_label.setFont(font)
        filters.addWidget(type_label)
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["All Types", "Directories", "Files", "Symlinks", "Other"])
        self.filter_combo.setMinimumWidth(160)
        self.filter_combo.currentTextChanged.connect(lambda text, m=mode: owner._on_page_filter(m, text))
        filters.addWidget(self.filter_combo)
        self.filter_status = QLabel("")
        font = self.filter_status.font(); font.setItalic(True)
        self.filter_status.setFont(font)
        filters.addWidget(self.filter_status)
        filters.addStretch(1)
        root.addLayout(filters)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        root.addWidget(self.splitter, 1)
        self.table = QTableWidget()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(lambda m=mode: owner._on_page_selection_changed(m))
        self.table.horizontalHeader().sectionClicked.connect(lambda section, m=mode: owner._on_page_header_clicked(m, section))
        self.table.horizontalHeader().sectionResized.connect(lambda *_args, m=mode: owner._save_page_column_widths(m))
        self.splitter.addWidget(self.table)

        self.details_panel = QWidget()
        details_layout = QVBoxLayout(self.details_panel)
        details_layout.setContentsMargins(8, 0, 0, 0)
        details_label = QLabel("Metadata Details")
        font = details_label.font(); font.setBold(True)
        font.setPointSize(max(font.pointSize(), 11))
        details_label.setFont(font)
        details_layout.addWidget(details_label)
        self.info = QTextEdit()
        self.info.setReadOnly(True)
        self.info.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        owner._metadata_font = apply_metadata_font(self.info)
        self.highlighter = MetadataHighlighter(self.info.document())
        details_layout.addWidget(self.info, 1)
        self.splitter.addWidget(self.details_panel)
        self.splitter.setSizes([480, 700])

        # Same geometrically constrained status surface in all four tabs.
        self.status_lbl = TabStatusLabel("Ready — choose a file or folder to inspect.")
        root.addWidget(self.status_lbl)


class PathInspectorTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.settings=QSettings("brunonlinespace","Path Inspector")
        self.active_tab = str(self.settings.value("mode", "access") or "access")
        if self.active_tab not in ALL_TABS: self.active_tab = "access"
        # Only the three inventory perspectives belong to the legacy controller.
        self.mode = self.active_tab if self.active_tab in MODES else "access"
        self.target_path=""; self.identity: TargetIdentity|None=None
        self.snapshots={m:None for m in MODES}
        self.runtime={m:{"search":str(self.settings.value(f"{m}/search","") or ""),
                         "filter":str(self.settings.value(f"{m}/filter","All Types") or "All Types"),
                         "selected":None,"scroll":0,"last_operation":None} for m in MODES}
        self.sort_state={}
        for mode in MODES:
            dc,dd=DEFAULT_SORT[mode]; col=str(self.settings.value(f"{mode}/sort_column",dc) or dc)
            if col not in {c[0] for c in COLUMNS[mode]}: col=dc
            desc=str(self.settings.value(f"{mode}/sort_desc","true" if dd else "false")).lower() in {"1","true","yes"}; self.sort_state[mode]=[col,desc]
        self.details_orientation=str(self.settings.value("details_orientation","horizontal") or "horizontal").lower()
        if self.details_orientation not in {"horizontal","vertical"}: self.details_orientation="horizontal"
        self.details_visible=str(self.settings.value("details_visible","true")).lower() not in {"0","false","no"}
        self._metadata_font=QFont("Monospace"); self._text_bg="#1e1e1e"; self._text_fg="#dcdcdc"; self._key_color=QColor("#4ec9b0"); self._value_color=QColor("#ce9178"); self._heading_color=QColor("#dcdcdc")
        self._visible_records=[]; self._column_callback=None; self._configuring=False; self._worker:OperationThread|None=None; self._worker_context=""
        self._worker_origin_mode=None; self._worker_target_path=None
        self._worker_target_signature=None
        self._worker_selected_source=None; self._worker_selected_signature=None
        # Target selection is session-only; discard any value saved by older releases.
        self.settings.remove("last_target")
        self.settings.sync()
        self._setup_ui(); self._setup_shortcuts(); self._restore_geometry(); self._activate_mode(self.mode,initial=True)
        self._render()
        if self.active_tab == "hex": self.hex_page.activate()

    def _setup_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)
        top = QHBoxLayout()
        heading = QLabel("Path Inspector")
        font = heading.font(); font.setBold(True)
        font.setPointSize(max(font.pointSize(), 11))
        heading.setFont(font)
        top.addWidget(heading)
        top.addStretch(1)
        self.clear_path_btn = QPushButton("Clear Path")
        self.clear_path_btn.setEnabled(False)
        self.clear_path_btn.setVisible(False)
        self.clear_path_btn.clicked.connect(self.clear_path)
        top.addWidget(self.clear_path_btn)
        self.choose_btn = QPushButton("Choose…")
        self.choose_btn.clicked.connect(self.choose_target)
        top.addWidget(self.choose_btn)
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh_active)
        top.addWidget(self.refresh_btn)
        self.options_btn = QPushButton("Options…")
        self.options_btn.clicked.connect(self.show_options)
        top.addWidget(self.options_btn)
        root.addLayout(top)

        target_row = QHBoxLayout()
        target_label = QLabel("Target:")
        font = target_label.font(); font.setBold(True); target_label.setFont(font)
        target_row.addWidget(target_label)
        self.target_label = QLabel("No target selected.")
        self.target_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        target_row.addWidget(self.target_label, 1)
        self.follow_btn = QPushButton("Follow Target")
        self.follow_btn.setVisible(False)
        self.follow_btn.clicked.connect(self.follow_symlink_target)
        target_row.addWidget(self.follow_btn)
        root.addLayout(target_row)

        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.tabs.tabBar().setExpanding(False)
        self.tabs.tabBar().setElideMode(Qt.TextElideMode.ElideNone)
        root.addWidget(self.tabs, 1)
        start_mode = self.mode
        self.pages = {}
        self._configuring = True
        try:
            for mode in MODES:
                page = PathInspectionPage(self, mode)
                self.pages[mode] = page
                self.tabs.addTab(page, MODE_TITLES[mode])
                self._bind_page(mode)
                self._configure_columns()
                page.column_visibility = self.column_visibility
                self._configure_actions()
                page.search.setText(self.runtime[mode]["search"])
                page.filter_combo.setCurrentText(self.runtime[mode]["filter"])
                self._style_page(page)
        finally:
            self._configuring = False
        self.hex_page = PathHexPage(self)
        app = QApplication.instance()
        if app is not None:
            app.aboutToQuit.connect(self.hex_page.shutdown_scan)
        self.tabs.addTab(self.hex_page, MODE_TITLES["hex"])
        self._bind_page(start_mode)
        self.tabs.setCurrentIndex(ALL_TABS.index(self.active_tab))
        self.tabs.currentChanged.connect(self._on_tab_changed)


    def _bind_page(self, mode: str):
        """Bind controller view accessors to an already existing tab page."""
        page = self.pages[mode]
        self.mode = mode
        self.search = page.search
        self.filter_combo = page.filter_combo
        self.filter_status = page.filter_status
        self.table = page.table
        self.info = page.info
        self.splitter = page.splitter
        self.details_panel = page.details_panel
        self.highlighter = page.highlighter
        self.action_buttons = page.action_buttons
        self.stop_btn = page.stop_btn
        self.column_visibility = page.column_visibility
        self._visible_records = page.visible_records

    def _on_tab_changed(self, index: int):
        if self._configuring or not (0 <= index < len(ALL_TABS)):
            return
        next_tab = ALL_TABS[index]
        if next_tab == self.active_tab:
            return
        was_hex = self.active_tab == "hex"
        if next_tab == "hex":
            self._save_runtime()  # Save the last inventory page before leaving it.
            self.active_tab = "hex"
            self.settings.setValue("mode", "hex")
            self.hex_page.activate()
        else:
            self.active_tab = next_tab
            self._activate_mode(next_tab, from_hex=was_hex)

    def _on_page_search(self, mode, text):
        if mode == self.mode:
            self._on_search(text)

    def _on_page_filter(self, mode, text):
        if mode == self.mode:
            self._on_filter(text)

    def _on_page_selection_changed(self, mode):
        if mode == self.mode:
            self._on_selection_changed()

    def _on_page_header_clicked(self, mode, section):
        if mode == self.mode:
            self._on_header_clicked(section)

    def _save_page_column_widths(self, mode):
        if mode == self.mode and not self._configuring:
            self._save_column_widths()

    def _setup_shortcuts(self):
        QShortcut(QKeySequence("F3"), self, activated=self.toggle_details)
        QShortcut(QKeySequence("F4"), self, activated=self._open_hex_metadata)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.toggle_orientation)
        QShortcut(QKeySequence("Ctrl+/"), self, activated=self.show_options)
        QShortcut(QKeySequence("Shift+F5"), self, activated=self.refresh_active)
        QShortcut(QKeySequence("Ctrl+Tab"), self, activated=lambda: self._cycle_tab(1))
        QShortcut(QKeySequence("Ctrl+Shift+Tab"), self, activated=lambda: self._cycle_tab(-1))

    def _open_hex_metadata(self):
        if self.active_tab == "hex": self.hex_page.show_metadata()

    def _cycle_tab(self, step: int):
        count = self.tabs.count()
        if count:
            self.tabs.setCurrentIndex((self.tabs.currentIndex() + step) % count)

    def _restore_geometry(self):
        self.set_details_orientation(self.details_orientation, persist=False)
        for page in self.pages.values():
            page.details_panel.setVisible(self.details_visible)
        self.hex_page.details_panel.setVisible(self.details_visible)

    def _save_column_widths(self, *_):
        if self._configuring or self.table.columnCount() == 0:
            return
        self.settings.setValue(f"{self.mode}/column_widths", [self.table.columnWidth(i) for i in range(self.table.columnCount())])

    def _save_runtime(self):
        st = self.runtime[self.mode]
        st["search"] = self.search.text()
        st["filter"] = self.filter_combo.currentText()
        rec = self.current_record()
        st["selected"] = self._record_key(rec) if rec else None
        st["scroll"] = self.table.verticalScrollBar().value()
        self._save_column_widths()

    def _activate_mode(self, mode: str, initial=False, from_hex=False):
        if mode not in MODES:
            return
        if not initial and mode == self.mode and not from_hex:
            return
        if not initial and not from_hex:
            self._save_runtime()
        if not initial:
            self.active_tab = mode
        self._bind_page(mode)
        if not (initial and self.active_tab == "hex"):
            self.settings.setValue("mode", mode)
        self._configuring = True
        try:
            if not (initial and self.active_tab == "hex") and self.tabs.currentIndex() != MODES.index(mode):
                self.tabs.setCurrentIndex(MODES.index(mode))
            self.search.setText(self.runtime[mode]["search"])
            self.filter_combo.setCurrentText(self.runtime[mode]["filter"])
            self._configure_actions()
        finally:
            self._configuring = False
        self._render()

    def _sync_all_actions(self):
        active_mode = self.mode
        try:
            for mode in MODES:
                self._bind_page(mode)
                self._configure_actions()
        finally:
            self._bind_page(active_mode)

    def _render_all_pages(self):
        active_mode = self.mode
        try:
            for mode in MODES:
                self._bind_page(mode)
                self._render()
        finally:
            self._bind_page(active_mode)

    def _configure_columns(self):
        defs=COLUMNS[self.mode]; self.table.clear(); self.table.setColumnCount(len(defs)); self.table.setHorizontalHeaderLabels([c[1] for c in defs])
        widths=self.settings.value(f"{self.mode}/column_widths")
        for i,col in enumerate(defs):
            w=col[2]
            if isinstance(widths,list) and i<len(widths):
                try:w=int(widths[i])
                except Exception:pass
            self.table.setColumnWidth(i,w)
        key=f"{self.mode}/hidden_columns"
        if self.settings.contains(key):
            hidden=self.settings.value(key,[]); hidden=[hidden] if isinstance(hidden,str) and hidden else (hidden or [])
        else:hidden=[cid for cid,_label,_w,_a,visible in defs if not visible]
        self.column_visibility=ColumnVisibilityController(self.table,defs,self.set_status)
        self.column_visibility.apply_hidden(hidden)
        self.column_visibility.set_changed_callback(lambda changed, m=self.mode: self._columns_changed_for(m, changed))
        self.pages[self.mode].column_visibility = self.column_visibility

    def _columns_changed_for(self, mode, hidden):
        self.settings.setValue(f"{mode}/hidden_columns", list(hidden))
        if mode == self.mode and callable(self._column_callback):
            try:self._column_callback(list(hidden))
            except Exception:pass

    def _configure_actions(self):
        for b in self.action_buttons:
            try:b.clicked.disconnect()
            except Exception:pass
            b.setText(""); b.setVisible(False); b.setEnabled(False)
        configs=[]
        if self.mode=="access":
            configs=[("Inspect Access",self.inspect_access_basic), ("Check Access…",self.check_access), ("Recursive Scan…",self.recursive_access), ("Check SELinux Context…",self.check_selinux_context)]
        elif self.mode=="integrity":
            configs=[("Verify…",self.verify_basic), ("Verify Contents…",self.verify_contents), ("Hard Links…",self.show_hard_links), ("Extended Attributes…",self.show_xattrs), ("Strings…",self.show_strings)]
        else:
            configs=[("Inspect Usage",self.inspect_usage_basic), ("Scan Usage",self.scan_usage_action)]
        # Recursive actions require the selected target itself to be a directory.
        # Keep them out of the action row for regular files, symlinks and no target.
        directory_target = bool(self.identity and self.identity.object_type == "Directory")
        directory_only = {"Recursive Scan…", "Verify Contents…", "Scan Usage"}
        for b,(text,slot) in zip(self.action_buttons,configs):
            b.setText(text)
            b.setVisible(text not in directory_only or directory_target)
            b.setEnabled(bool(self.identity) and self._worker is None
                         and not (hasattr(self, "hex_page") and self.hex_page._scanning))
            b.clicked.connect(slot)
        # Every tab exposes Stop only while a cancellable operation exists.
        self._sync_stop_controls()

    def _update_clear_path_control(self):
        available = bool(self.target_path and self.identity is not None
                         and self._worker is None and not self.hex_page._scanning)
        self.clear_path_btn.setEnabled(available)
        self.clear_path_btn.setVisible(available)

    def _sync_stop_controls(self):
        """Keep Stop available on whichever tab is selected during an operation."""
        hex_page = getattr(self, "hex_page", None)
        active_worker = self._worker
        active_hex = bool(hex_page is not None and hex_page._scanning)
        active = active_worker is not None or active_hex
        cancel_requested = (
            (active_worker is not None and active_worker.cancel_requested)
            or (active_hex and hex_page.cancel_requested)
        )
        for page in self.pages.values():
            page.stop_btn.setVisible(active)
            page.stop_btn.setEnabled(active and not cancel_requested)
        if hex_page is not None:
            hex_page.stop_btn.setVisible(active)
            hex_page.stop_btn.setEnabled(active and not cancel_requested)

    def choose_target(self):
        dlg=ChooseTargetDialog(self)
        if dlg.exec()==QDialog.DialogCode.Accepted and dlg.choice:
            try:self.set_target(dlg.choice)
            except Exception as exc: QMessageBox.warning(self,APPLET_NAME,f"Could not inspect target:\n\n{exc}")

    def clear_path(self):
        """Discard the shared target and all four completed inspection inventories."""
        if self._worker is not None or self.hex_page._scanning:
            return
        self.target_path = ""
        self.identity = None
        self.target_label.setText("No target selected.")
        self.follow_btn.setVisible(False)
        self.follow_btn.setEnabled(False)
        self.snapshots = {mode: None for mode in MODES}
        for mode in MODES:
            self.runtime[mode]["selected"] = None
            self.runtime[mode]["last_operation"] = None
            self.runtime[mode]["scroll"] = 0
        self._render_all_pages()
        self.hex_page.target_changed("", None)
        for mode in MODES:
            self.set_status("Ready — choose a file or folder to inspect.", mode=mode)
        self._update_clear_path_control()

    def set_target(self,path:str,inspect=False):
        if self._worker is not None or (hasattr(self, "hex_page") and self.hex_page._scanning):
            QMessageBox.information(self, APPLET_NAME, "Stop the active inspection before changing the target.")
            return
        ident=inspect_identity(path)
        self.target_path=ident.path; self.identity=ident; self.target_label.setText(self.target_path)
        self._update_clear_path_control()
        self.follow_btn.setVisible(ident.object_type=="Symlink"); self.follow_btn.setEnabled(ident.object_type=="Symlink" and ident.target_exists is not False)
        self.snapshots={m:None for m in MODES}
        for m in MODES:
            self.runtime[m]["selected"]=None; self.runtime[m]["last_operation"]=None
        self._render_all_pages()
        self.hex_page.target_changed(self.target_path, ident)
        for mode in MODES:
            self.set_status(f"Target selected: {self.target_path}. Choose an explicit {MODE_TITLES[mode]} operation.", mode=mode)
        if self.active_tab == "hex": self.hex_page.activate()
        if inspect:self.refresh_active()


    def follow_symlink_target(self):
        if not self.identity or self.identity.object_type != "Symlink": return
        try:
            resolved=os.path.realpath(self.target_path)
            if not os.path.exists(resolved):
                QMessageBox.information(self,"Follow Target","The symbolic-link target does not currently exist."); return
            self.set_target(resolved)
        except Exception as exc:self._error("Follow Target failed",exc)

    def _base_target_record(self):
        if not self.identity:return None
        i=self.identity
        return {"path":i.path,"name":i.name,"object_type":i.object_type,"owner":i.user,"group":i.group,"uid":i.uid,"gid":i.gid,"mode":i.mode_text,"device_id":i.device_id,"inode":i.inode,"hard_link_count":i.hard_link_count,"apparent_bytes":i.apparent_bytes,"allocated_bytes":i.allocated_bytes}

    def _snapshot_records(self):
        snap=self.snapshots.get(self.mode)
        return list(snap.get("records",[])) if snap else []

    def _record_key(self,rec):
        if rec is None:return None
        if isinstance(rec,dict):return rec.get("path") or rec.get("name")
        return getattr(rec,"path",None) or getattr(rec,"name",None)

    def _display_record(self,rec):
        if isinstance(rec,dict): d=dict(rec)
        else:d=asdict(rec)
        if self.mode=="access":
            if isinstance(rec,AccessRecord):
                bits=[]
                if rec.access_account:
                    bits=[f"R:{rec.dac_read}",f"W:{rec.dac_write}",f"X:{rec.dac_execute}",f"T:{rec.dac_traverse}"]
                d["dac_access"]=" ".join(bits)
        elif self.mode=="usage":
            snap=self.snapshots.get("usage"); parent_alloc=snap.get("root_allocated",0) if snap else 0
            alloc=int(d.get("recursive_allocated_bytes",0) or 0)
            d["percent_parent"]=(alloc*100.0/parent_alloc) if parent_alloc>0 else None
        return d

    def _search_hay(self,rec):
        d=self._display_record(rec); return " ".join(str(v) for v in d.values()).lower()

    def _type_match(self,rec,selected):
        if selected in {"","All Types"}:return True
        typ=str(self._display_record(rec).get("object_type","")).lower()
        if selected=="Directories":return typ=="directory"
        if selected=="Files":return typ=="file"
        if selected=="Symlinks":return typ=="symlink"
        return typ not in {"directory","file","symlink"}

    def _filter_records(self,records):
        q=self.search.text().strip().lower(); selected=self.filter_combo.currentText(); return [r for r in records if self._type_match(r,selected) and (not q or q in self._search_hay(r))]

    def _sort_records(self,records):
        field,desc=self.sort_state[self.mode]
        def key(rec):
            v=self._display_record(rec).get(field,"")
            if v is None:return float("-inf") if field in NUMERIC_FIELDS else ""
            if field in NUMERIC_FIELDS:
                try:return float(v)
                except Exception:return float("-inf")
            return str(v).casefold()
        try:return sorted(records,key=key,reverse=desc)
        except Exception:return list(records)

    def _make_item(self,value,field,alignment):
        if field in {"recursive_apparent_bytes","recursive_allocated_bytes","apparent_bytes"} and value not in {None,""}:
            try:text=format_bytes(int(value)); item=NumericTableWidgetItem(text,int(value))
            except Exception:item=QTableWidgetItem(str(value))
        elif field=="percent_parent":
            if value is None:text="Unavailable"; raw=-1.0
            else:text=f"{float(value):.1f}%"; raw=float(value)
            item=NumericTableWidgetItem(text,raw)
        elif field in NUMERIC_FIELDS:
            try:item=NumericTableWidgetItem(str(int(value)),int(value))
            except Exception:item=QTableWidgetItem(str(value if value is not None else ""))
        else:item=QTableWidgetItem(str(value if value is not None else ""))
        item.setTextAlignment((Qt.AlignmentFlag.AlignRight if alignment=="right" else Qt.AlignmentFlag.AlignLeft)|Qt.AlignmentFlag.AlignVCenter)
        return item

    def _render(self):
        records=self._snapshot_records(); visible=self._sort_records(self._filter_records(records)); selected_key=self.runtime[self.mode].get("selected")
        self._visible_records=visible
        self.pages[self.mode].visible_records=visible
        scroll_position=self.runtime[self.mode]["scroll"]
        self.table.blockSignals(True); self.table.setSortingEnabled(False); self.table.setRowCount(len(visible)); selected_row=-1
        defs=COLUMNS[self.mode]
        for r,rec in enumerate(visible):
            d=self._display_record(rec)
            for c,(field,_label,_w,align,_vis) in enumerate(defs):
                item=self._make_item(d.get(field,""),field,align)
                if c==0:item.setData(Qt.ItemDataRole.UserRole,rec)
                self.table.setItem(r,c,item)
            if selected_key is not None and self._record_key(rec)==selected_key:selected_row=r
        if visible:
            if selected_row<0:selected_row=0
            self.table.selectRow(selected_row)
            self.runtime[self.mode]["selected"]=self._record_key(visible[selected_row])
            self._show_metadata(visible[selected_row])
        else:
            self.table.clearSelection(); self.info.clear(); self.runtime[self.mode]["selected"]=None
        self.table.verticalScrollBar().setValue(scroll_position)
        self.table.blockSignals(False)
        self.filter_status.setText(f"Showing {len(visible)} of {len(records)}" if len(visible)!=len(records) else "")
        self._configure_actions()

    def current_record(self):
        row=self.table.currentRow()
        if row<0:return None
        item=self.table.item(row,0); return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _on_selection_changed(self):
        if self.table.signalsBlocked():return
        rec=self.current_record()
        if rec is None:self.info.clear();return
        self.runtime[self.mode]["selected"]=self._record_key(rec); self.runtime[self.mode]["scroll"]=self.table.verticalScrollBar().value(); self._show_metadata(rec)

    def _on_search(self,text):
        if self._configuring:return
        self.runtime[self.mode]["search"]=text; self.runtime[self.mode]["scroll"]=0
        self.settings.setValue(f"{self.mode}/search",text)
        self._render()
    def _on_filter(self,text):
        if self._configuring:return
        self.runtime[self.mode]["filter"]=text; self.runtime[self.mode]["scroll"]=0
        self.settings.setValue(f"{self.mode}/filter",text)
        self._render()

    def _on_header_clicked(self,section):
        defs=COLUMNS[self.mode]
        if not 0<=section<len(defs):return
        field=defs[section][0]; current,desc=self.sort_state[self.mode]
        if current==field:desc=not desc
        else:desc=False
        self.sort_state[self.mode]=[field,desc]; self.settings.setValue(f"{self.mode}/sort_column",field); self.settings.setValue(f"{self.mode}/sort_desc",desc); self._render()

    def _show_metadata(self,rec):
        d=self._display_record(rec); snap=self.snapshots.get(self.mode) or {}; lines=[]
        def sec(name):
            if lines and lines[-1]!="":lines.append("")
            lines.append(f"--- {name} ---")
        def kv(k,v):lines.append(f"{k}: {v if v not in {None,''} else 'Unavailable'}")
        acquired=snap.get("acquired_at"); acq=acquired.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z") if isinstance(acquired,datetime) else "Unavailable"
        if self.mode=="access":
            sec("TARGET"); kv("Path",d.get("path")); kv("Type",d.get("object_type")); kv("Owner",d.get("owner")); kv("Group",d.get("group")); kv("Mode",d.get("mode"))
            sec("ACCESS EVIDENCE"); kv("POSIX ACL",d.get("acl")); kv("SELinux Context",d.get("selinux")); kv("Filesystem Capabilities",d.get("capabilities"))
            if d.get("access_account"):
                sec("ACCOUNT CHECK"); kv("Account",d.get("access_account")); kv("Read (DAC/ACL)",d.get("dac_read")); kv("Write (DAC/ACL)",d.get("dac_write")); kv("Execute (DAC/ACL)",d.get("dac_execute")); kv("Traverse",d.get("dac_traverse")); kv("SELinux Policy Decision","Not evaluated — use SELinux Inspector for policy inspection")
            sec("FILE IDENTITY"); kv("UID",d.get("uid")); kv("GID",d.get("gid")); kv("Device ID",d.get("device_id")); kv("Inode",d.get("inode")); kv("Hard Link Count",d.get("hard_link_count"))
            sec("SOURCE"); kv("Metadata","lstat + POSIX ACL/xattr evidence"); kv("Acquired",acq)
        elif self.mode=="integrity":
            sec("TARGET"); kv("Path",d.get("path")); kv("Type",d.get("object_type")); kv("Size",format_bytes(int(d.get("apparent_bytes",0) or 0)))
            sec("HASH"); kv("SHA-256",d.get("sha256") or ("Not applicable" if d.get("object_type")!="File" else "Not requested"))
            sec("ELF"); kv("ELF Type",d.get("elf_type")); kv("Architecture",d.get("architecture")); kv("Build ID",d.get("build_id"))
            sec("PACKAGE"); kv("Package Owner",d.get("package_owner")); kv("Package Version",d.get("package_version")); kv("Verification",d.get("package_verification")); kv("Provider",d.get("package_provider"))
            sec("SECURITY AND ATTRIBUTES"); kv("Extended Attributes",d.get("xattr_count")); kv("Filesystem Capabilities",d.get("capabilities")); kv("SELinux Context",d.get("selinux"))
            sec("FILE IDENTITY"); kv("Device ID",d.get("device_id")); kv("Inode",d.get("inode")); kv("Hard Link Count",d.get("hard_link_count"))
            sec("SOURCE"); kv("Hash","selected file bytes (SHA-256)"); kv("ELF","direct ELF header/note parsing"); kv("Package","target-scoped RPM/dpkg metadata where available"); kv("Acquired",acq)
        else:
            sec("ENTRY"); kv("Name",d.get("name")); kv("Type",d.get("object_type")); kv("Path",d.get("path"))
            sec("USAGE"); kv("Apparent Size",format_bytes(int(d.get("recursive_apparent_bytes",0) or 0))); kv("Allocated Size",format_bytes(int(d.get("recursive_allocated_bytes",0) or 0))); pct=d.get("percent_parent"); kv("Percent of Parent (Allocated)",f"{pct:.1f}%" if pct is not None else "Unavailable")
            sec("CONTENTS"); kv("Files",d.get("files",0)); kv("Directories",d.get("directories",0)); kv("Symlinks",d.get("symlinks",0)); kv("Other Entries",d.get("other",0)); kv("Inaccessible Entries",d.get("inaccessible",0)); kv("Vanished During Scan",d.get("vanished",0)); kv("Hard-linked Duplicates",d.get("hard_link_duplicates",0))
            sec("FILE IDENTITY"); kv("Device ID",d.get("device_id")); kv("Inode",d.get("inode")); kv("Hard Link Count",d.get("hard_link_count")); kv("Traversal", "Not entered — different device" if d.get("boundary") else "Included")
            sec("SCAN"); kv("Scan Root",snap.get("root",self.target_path)); kv("Starting Device",snap.get("root_device")); kv("Stay on Starting Device","Yes"); kv("Symlinks Followed","No"); kv("Acquired",acq)
            sec("SOURCE"); kv("Directory Enumeration","scandir"); kv("Metadata","lstat/stat fields"); kv("Allocation","st_blocks × 512")
        self.info.setPlainText("\n".join(lines))

    def _snapshot(self,mode,records,operation,**extra):
        return {"records":list(records),"operation":operation,"acquired_at":datetime.now(timezone.utc),**extra}

    def _set_snapshot(self,mode,snapshot):
        self.snapshots[mode]=snapshot; self.runtime[mode]["last_operation"]=snapshot.get("operation"); self.runtime[mode]["selected"]=None
        if self.mode==mode:self._render()

    def inspect_access_basic(self):
        if not self._require_target():return
        try:rec=inspect_access(self.target_path); self._set_snapshot("access",self._snapshot("access",[rec],"basic")); self.set_status("Access evidence inspected for selected target.")
        except Exception as exc:self._error("Access inspection failed",exc)

    def check_access(self):
        if not self._require_target():return
        account,ok=QInputDialog.getText(self,"Check Access","Existing account name or UID:")
        if not ok or not account.strip():return
        try:
            rec=inspect_access(self.target_path,account.strip()); decision=evaluate_dac(self.target_path,account.strip())
            self._set_snapshot("access",self._snapshot("access",[rec],"account",account=decision.account)); self.set_status(f"Calculated DAC/ACL access evidence for {decision.account}. SELinux policy is not evaluated here.")
        except Exception as exc:self._error("Access check failed",exc)


    def check_selinux_context(self):
        """Explicit target-only policy-label comparison; no SELinux policy inventory."""
        if not self._require_target():
            return
        path = self.target_path
        # The SELinux check is intentionally independent of Access's snapshot.
        try:
            record = check_selinux_context(path)
        except Exception as exc:
            self._error("SELinux File Context Check failed", exc)
            return
        if path != self.target_path:
            return
        SELinuxContextCheckDialog(self, record).exec()
        if record["result"] == "Matches policy":
            self.set_status("The current file context matches the policy expectation.")
        elif record["result"] == "Differs from policy expectation":
            self.set_status("The current file context differs from the policy expectation.")
        else:
            self.set_status("File context checked, but a complete comparison was unavailable.")

    def recursive_access(self):
        if not self._require_directory("Recursive Access Scan"):return
        account,ok=QInputDialog.getText(self,"Recursive Access Scan","Optional account name or UID for DAC/ACL checks (leave blank for metadata-only scan):")
        if not ok:return
        acct=account.strip() or None
        self._start_worker("access-recursive",lambda cancel,progress:scan_access(self.target_path,acct,cancel,progress,stay_on_device=True),lambda result:self._finish_access_scan(result,acct))

    def _finish_access_scan(self,result,acct):
        records,counts=result; snap=self._snapshot("access",records,"recursive",counts=counts,account=acct or ""); self._set_snapshot("access",snap); self.set_status(f"Access scan complete: {counts['examined']} entries; {counts['inaccessible']} inaccessible; {counts['vanished']} vanished; {counts['errors']} errors.", mode="access")

    def verify_basic(self):
        if not self._require_target():return
        self._start_worker(
            "integrity-verify",
            lambda cancel,progress: inspect_integrity(self.target_path,do_hash=True,do_package=True,cancel=cancel),
            self._finish_verify_basic,
        )

    def _finish_verify_basic(self,rec):
        self._set_snapshot("integrity",self._snapshot("integrity",[rec],"verify")); self.set_status("Integrity verification complete for selected target.")

    def verify_contents(self):
        if not self._require_directory("Verify Contents"):return
        dlg=VerifyContentsDialog(self)
        if dlg.exec()!=QDialog.DialogCode.Accepted:return
        do_hash=dlg.hash_box.isChecked(); do_pkg=dlg.package_box.isChecked(); self.settings.setValue("integrity_recursive_package",do_pkg)
        self._start_worker("integrity-recursive",lambda cancel,progress:scan_integrity(self.target_path,do_hash,do_pkg,cancel,progress,stay_on_device=True),lambda result:self._finish_integrity_scan(result,do_hash,do_pkg))

    def _finish_integrity_scan(self,result,do_hash,do_pkg):
        records,counts=result; self._set_snapshot("integrity",self._snapshot("integrity",records,"recursive",counts=counts,hash=do_hash,package=do_pkg)); self.set_status(f"Integrity scan complete: {counts['verified']} of {counts['examined']} entries inspected; {counts['inaccessible']} inaccessible; {counts['vanished']} vanished; {counts['errors']} errors.", mode="integrity")

    def inspect_usage_basic(self):
        if not self._require_target():return
        try:
            i=inspect_identity(self.target_path)
            node=UsageNode(i.path,i.name,i.object_type,i.device_id,i.inode,i.hard_link_count,i.apparent_bytes,i.allocated_bytes,i.apparent_bytes,i.allocated_bytes,files=1 if i.object_type=="File" else 0,directories=1 if i.object_type=="Directory" else 0,symlinks=1 if i.object_type=="Symlink" else 0,other=1 if i.object_type not in {"File","Directory","Symlink"} else 0)
            self._set_snapshot("usage",self._snapshot("usage",[node],"basic",root=self.target_path,root_device=i.device_id,root_allocated=i.allocated_bytes,root_apparent=i.apparent_bytes)); self.set_status("Usage metadata inspected for selected target. No recursive traversal was performed.")
        except Exception as exc:self._error("Usage inspection failed",exc)

    def scan_usage_action(self):
        if not self._require_directory("Scan Usage"):
            if self.identity and self.identity.object_type!="Directory": self.inspect_usage_basic()
            return
        self._start_worker("usage-recursive",lambda cancel,progress:scan_usage(self.target_path,cancel,progress),self._finish_usage_scan)

    def _finish_usage_scan(self,snap:UsageSnapshot):
        snapshot=self._snapshot("usage",list(snap.children),"recursive",root=snap.root,root_device=snap.root_device,root_allocated=snap.root_allocated_bytes,root_apparent=snap.root_apparent_bytes,counts={"examined":snap.examined,"inaccessible":snap.inaccessible,"vanished":snap.vanished,"errors":snap.errors,"hard_link_duplicates":snap.hard_link_duplicates})
        self._set_snapshot("usage",snapshot); self.set_status(f"Usage scan complete: {snap.examined} entries; {snap.inaccessible} inaccessible; {snap.vanished} vanished; {snap.hard_link_duplicates} hard-linked duplicate paths excluded from allocated totals.", mode="usage")

    def show_xattrs(self):
        path=self._selected_path_or_target()
        if not path:return
        rows=[[name,size,value] for name,size,value in read_xattrs(path)]
        SimpleTableDialog(self,"Extended Attributes — Path Inspector",f"Extended attributes of {path}. Values are shown as UTF-8 text where safe, otherwise hexadecimal.",["Name","Bytes","Value"],rows).exec()

    def show_strings(self):
        path=self._selected_path_or_target()
        if not path:return
        try:
            st=os.lstat(path)
            if not statmod.S_ISREG(st.st_mode): QMessageBox.information(self,"Strings","Strings can be extracted only from a selected regular file."); return
        except Exception as exc:self._error("Strings extraction failed",exc); return
        min_len=int(self.settings.value("strings_min",4)); max_mib=int(self.settings.value("strings_max_mib",64))
        self._start_worker(
            "strings",
            lambda cancel,progress: extract_strings(path,min_len,max_mib*1024*1024,5000,cancel,progress),
            lambda result:self._finish_strings(path,min_len,result),
            publish_snapshot=False,
            selected_source_path=path,
        )

    def _finish_strings(self,path,min_len,result):
        strings,trunc=result; rows=[[f"0x{off:x}",text] for off,text in strings]
        heading=f"Printable ASCII strings from {path}; minimum length {min_len}." + (" Output was truncated by the configured safety limit." if trunc else "")
        SimpleTableDialog(self,"Strings — Path Inspector",heading,["Offset","String"],rows,1000,700).exec(); self.set_status(f"Strings extraction complete: {len(strings)} strings shown.", mode="integrity")

    def show_hard_links(self):
        path=self._selected_path_or_target()
        if not path:return
        try:st=os.lstat(path)
        except Exception as exc:self._error("Hard Links",exc);return
        if st.st_nlink<=1:
            QMessageBox.information(self,"Hard Links","The selected object reports a hard-link count of 1; no additional path names are expected.");return
        scope=self.target_path if self.identity and self.identity.object_type=="Directory" else str(Path(self.target_path).parent)
        if QMessageBox.question(self,"Hard Links",f"Search recursively for paths sharing device/inode with:\n\n{path}\n\nSearch scope:\n{scope}\n\nThe search stays on the starting device and never follows symlinks.")!=QMessageBox.StandardButton.Yes:return
        self._start_worker("hard-links",lambda cancel,progress:find_hard_links(path,scope,cancel,progress),lambda result:self._finish_hard_links(path,scope,result),publish_snapshot=False)

    def _finish_hard_links(self,path,scope,result):
        matches,counts=result; rows=[[m] for m in matches]; heading=f"Hard-link paths sharing the selected object's (st_dev, st_ino), searched beneath {scope}. Examined {counts['examined']} entries; {counts['inaccessible']} inaccessible; {counts['vanished']} vanished."
        SimpleTableDialog(self,"Hard Links — Path Inspector",heading,["Path"],rows,900,560).exec(); self.set_status(f"Hard-link search complete: {len(matches)} matching paths.", mode="integrity")

    def _selected_path_or_target(self):
        if not self._require_target():return ""
        rec=self.current_record(); p=self._display_record(rec).get("path") if rec is not None else self.target_path
        return str(p or self.target_path)

    def refresh_active(self):
        if self.hex_page._scanning: return
        if self.active_tab == "hex":
            if not self.target_path:
                QMessageBox.information(self, APPLET_NAME, "Choose a file or folder first.")
                return
            if self._worker: return
            try:
                ident = inspect_identity(self.target_path)
            except OSError as exc:
                self.hex_page.refresh_target()
                return
            self.identity = ident
            self.follow_btn.setVisible(ident.object_type == "Symlink")
            self.follow_btn.setEnabled(ident.object_type == "Symlink" and ident.target_exists is not False)
            self.hex_page.refresh_target(ident)
            return
        if not self._require_target():return
        if self._worker:return
        try:self.identity=inspect_identity(self.target_path)
        except Exception as exc:self._error("Target refresh failed",exc);return
        op=self.runtime[self.mode].get("last_operation")
        if self.mode=="access":
            if op=="recursive":self.recursive_access()
            elif op=="account":self.check_access()
            else:self.inspect_access_basic()
        elif self.mode=="integrity":
            if op=="recursive":self.verify_contents()
            else:self.verify_basic()
        else:
            if op=="recursive":self.scan_usage_action()
            else:self.inspect_usage_basic()

    def _start_worker(self,context,operation,on_result,publish_snapshot=True,*,selected_source_path=None):
        if self._worker or self.hex_page._scanning:return
        source_signature = None
        if context in ("integrity-verify", "integrity-recursive"):
            try:
                source_signature = _integrity_target_signature(
                    self.target_path, recursive=context == "integrity-recursive")
            except OSError as exc:
                self._error("Integrity inspection failed", exc)
                return
        selected_signature = None
        if selected_source_path is not None:
            try:
                selected_signature = _integrity_target_signature(selected_source_path, recursive=False)
            except OSError as exc:
                self._error("Strings extraction failed", exc)
                return
        self._worker_context=context; worker=OperationThread(operation,self); self._worker=worker
        self._worker_target_signature = source_signature
        self._worker_selected_source = selected_source_path
        self._worker_selected_signature = selected_signature
        worker.progress.connect(self._worker_progress)
        worker.resultReady.connect(lambda result:self._worker_result(worker,result,on_result))
        worker.failed.connect(lambda text:self._worker_failed(worker,text))
        worker.cancelled.connect(lambda:self._worker_cancelled(worker))
        worker.finished.connect(lambda:self._worker_finished(worker))
        self._worker_origin_mode=self.mode; self._worker_target_path=self.target_path
        self.choose_btn.setEnabled(False); self.refresh_btn.setEnabled(False)
        self._update_clear_path_control()
        self._sync_all_actions()
        self._sync_stop_controls()
        self.set_status(f"Running {context.replace('-',' ')}…", mode=self._worker_origin_mode); worker.start()

    def _worker_progress(self,count,path):
        if self._worker_context=="strings": self.set_status(f"Strings… {format_bytes(count)} read — {path}", mode=self._worker_origin_mode)
        else: self.set_status(f"{self._worker_context.replace('-',' ').title()}… {count} entries examined — {path}", mode=self._worker_origin_mode)
    def _worker_result(self,worker,result,on_result):
        if worker is not self._worker:return
        if self.target_path != self._worker_target_path:
            self.set_status("Discarded a result belonging to a previous target.", mode=self._worker_origin_mode)
            return
        if self._worker_target_signature is not None:
            try:
                current_signature = _integrity_target_signature(
                    self.target_path, recursive=self._worker_context == "integrity-recursive")
            except OSError:
                current_signature = None
            if current_signature != self._worker_target_signature:
                self.set_status("Discarded Integrity result: selected target changed during inspection.", mode=self._worker_origin_mode)
                return
        if self._worker_selected_source is not None:
            try:
                current_signature = _integrity_target_signature(
                    self._worker_selected_source, recursive=False)
            except OSError:
                current_signature = None
            if current_signature != self._worker_selected_signature:
                self.set_status("Discarded Strings result: selected file changed during inspection.", mode=self._worker_origin_mode)
                return
            # A different inventory selection must not receive the old row's result.
            if self._selected_path_or_target() != self._worker_selected_source:
                self.set_status("Discarded Strings result: inventory selection changed during inspection.", mode=self._worker_origin_mode)
                return
        on_result(result)
    def _worker_failed(self,worker,text):
        if worker is not self._worker:return
        QMessageBox.warning(self,APPLET_NAME,f"Operation failed:\n\n{text}"); self.set_status(f"Operation failed: {text}", mode=self._worker_origin_mode)
    def _worker_cancelled(self,worker):
        if worker is not self._worker:return
        self.set_status("Operation cancelled. Previous completed snapshot retained.", mode=self._worker_origin_mode)
    def _worker_finished(self,worker):
        if worker is not self._worker:
            return
        self._worker=None; self._worker_context=""
        self._worker_origin_mode=None; self._worker_target_path=None
        self._worker_target_signature=None
        self._worker_selected_source=None; self._worker_selected_signature=None
        self.choose_btn.setEnabled(True); self.refresh_btn.setEnabled(True)
        self._update_clear_path_control()
        self._sync_all_actions()
        self._sync_stop_controls()
    def stop_operation(self):
        if self._worker is not None:
            self._worker.request_cancel()
            self.set_status("Stopping operation…", mode=self._worker_origin_mode)
        elif self.hex_page._scanning:
            self.hex_page.request_cancel()
        self._sync_stop_controls()

    def _require_target(self):
        if self.identity and self.target_path and os.path.lexists(self.target_path):return True
        QMessageBox.information(self,APPLET_NAME,"Choose a file or folder first."); return False
    def _require_directory(self,title):
        if not self._require_target():return False
        try:st=os.lstat(self.target_path)
        except OSError:return False
        if not statmod.S_ISDIR(st.st_mode) or statmod.S_ISLNK(st.st_mode):
            QMessageBox.information(self,title,"This recursive operation requires the selected target itself to be a directory. Symbolic links are not followed."); return False
        return True
    def _error(self,title,exc):QMessageBox.warning(self,title,str(exc)); self.set_status(f"{title}: {exc}")

    def _protected_export_sources(self):
        """All current inspected source identities, including hidden inventory rows."""
        sources = []
        if self.identity is not None:
            sources.append((self.identity.path, self.identity.device_id, self.identity.inode))
        for mode in MODES:
            snapshot = self.snapshots.get(mode) or {}
            for record in snapshot.get("records", ()):
                path = record.get("path") if isinstance(record, dict) else getattr(record, "path", None)
                device = record.get("device_id") if isinstance(record, dict) else getattr(record, "device_id", None)
                inode = record.get("inode") if isinstance(record, dict) else getattr(record, "inode", None)
                if path:
                    sources.append((path, device, inode))
        if self.hex_page.snapshot is not None:
            for record in self.hex_page.snapshot.records:
                sources.append((record.path, record.device, record.inode))
        return sources

    def export_active_mode(self):
        if self.active_tab == "hex":
            self.hex_page.export_inventory()
            return
        records=list(self._visible_records)
        if not records:QMessageBox.information(self,"Export","There are no visible completed records to export.");return
        defs=COLUMNS[self.mode]; hidden=set(self.column_visibility.hidden_columns()) if hasattr(self,"column_visibility") else set(); cols=[c for c in defs if c[0] not in hidden]
        display=[]
        for rec in records:
            d=self._display_record(rec); item={}
            for c in cols:
                key=c[0]; value=d.get(key,"")
                # Structured export preserves byte/count values numerically. Human formatting remains a view concern.
                item[key]=value
            display.append(item)
        snap=self.snapshots.get(self.mode) or {}; sections={"Inspection":f"Target: {self.target_path}\nMode: {MODE_TITLES[self.mode]}\nOperation: {snap.get('operation','')}\nAcquired: {snap.get('acquired_at','')}\nSymlinks followed: No\nRecursive device boundary: starting st_dev"}
        path=export_records_dialog(self,f"Path Inspector — {MODE_TITLES[self.mode]}",display,columns=cols,sections=sections,protected_sources=self._protected_export_sources())
        if path is not None:self.set_status(f"Exported {len(display)} visible {MODE_TITLES[self.mode].lower()} records to {path}")

    def show_options(self):PathOptionsDialog(self).exec()
    def set_status(self, text, mode=None):
        """Update the originating inspection page, never a shared status bar."""
        page = self.pages[mode or self.mode]
        page.status_lbl.setText(str(text))
    def toggle_details(self):
        current_panel = self.hex_page.details_panel if self.active_tab == "hex" else self.pages[self.mode].details_panel
        self.details_visible = not current_panel.isVisible()
        for page in self.pages.values():
            page.details_panel.setVisible(self.details_visible)
        self.hex_page.details_panel.setVisible(self.details_visible)
        if self.details_visible:
            self.set_details_orientation(self.details_orientation, persist=False)
        self.settings.setValue("details_visible", self.details_visible)

    def toggle_orientation(self):
        self.set_details_orientation("vertical" if self.details_orientation == "horizontal" else "horizontal", persist=True)

    def set_details_orientation(self, orientation, persist=True):
        orientation = str(orientation).lower()
        if orientation not in {"horizontal", "vertical"}:
            return
        self.details_orientation = orientation
        self._configuring = True
        try:
            for page in list(self.pages.values()) + [self.hex_page]:
                details_layout = page.details_panel.layout()
                if orientation == "vertical":
                    page.splitter.setOrientation(Qt.Orientation.Vertical)
                    if details_layout is not None:
                        details_layout.setContentsMargins(0, 8, 0, 0)
                    page.splitter.setSizes([430, 330])
                else:
                    page.splitter.setOrientation(Qt.Orientation.Horizontal)
                    if details_layout is not None:
                        details_layout.setContentsMargins(8, 0, 0, 0)
                    page.splitter.setSizes([480, 700])
        finally:
            self._configuring = False
        if persist:
            self.settings.setValue("details_orientation", orientation)

    def _style_page(self, page):
        page.info.setStyleSheet("QTextEdit { " + f"background:{self._text_bg}; color:{self._text_fg}; border:1px solid #666; {metadata_font_qss(self._metadata_font)} " + "}")
        page.highlighter.set_colors(self._key_color, self._value_color, self._heading_color)

    def _update_info_style(self):
        for page in self.pages.values():
            self._style_page(page)
        if hasattr(self, "hex_page"): self.hex_page.apply_appearance()

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}
        self._column_callback = column_visibility_callback
        for page in self.pages.values():
            self._metadata_font = apply_metadata_font(page.info, settings.get("metadata_font", ""))
        self._update_info_style()
        hidden = settings.get("hidden_columns")
        if hidden is not None and self.column_visibility is not None:
            self.column_visibility.apply_hidden(hidden)

    def set_theme_colors(self, text_bg, text_fg, key_fg, value_fg, status_bg, status_fg):
        self._text_bg = text_bg; self._text_fg = text_fg
        self._key_color = QColor(key_fg); self._value_color = QColor(value_fg)
        self._heading_color = QColor(text_fg)
        self._update_info_style()
        for page in self.pages.values():
            page.status_lbl.set_status_colors(status_bg, status_fg)
        self.hex_page.set_status_colors(status_bg, status_fg)

    def get_export_records(self):return list(self.hex_page.visible_records) if self.active_tab == "hex" else list(self._visible_records)
    def export_current_data(self):self.export_active_mode()

    def closeEvent(self, event):
        self.hex_page.shutdown_scan()
        self.hex_page.release_source()
        super().closeEvent(event)


def create_applet(parent=None):return PathInspectorTab(parent)


def run_standalone():
    import sys
    app=QApplication.instance() or QApplication(sys.argv); app.setApplicationName(APPLET_NAME); app.setOrganizationName("brunonlinespace")
    window=QMainWindow(); window.setWindowTitle(f"{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet"); icon_path=Path(__file__).resolve().parent/"icon.png"
    if icon_path.is_file():window.setWindowIcon(QIcon(str(icon_path)))
    window.setCentralWidget(PathInspectorTab())
    # Style only the standalone applet window, never QApplication or native choosers.
    window.setStyleSheet(STANDALONE_STYLESHEET)
    window.resize(1280,800); window.show(); return app.exec()


if __name__=="__main__":raise SystemExit(run_standalone())
