"""Bounded, non-following, read-only directory inventory for Hex Inspector.

A directory scan obtains file metadata only. It NEVER opens or reads contents.
Acquisition is explicit; no watching or background filesystem scans.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import stat as statmod
from typing import Callable

MAX_FILE_ROWS = 50_000
MAX_DIRECTORY_VISITS = 10_000


@dataclass(frozen=True)
class FileRecord:
    path: str
    name: str
    extension: str
    size: int
    modified_ns: int
    permissions: str
    inode: int
    device: int
    mode: int

    @property
    def key(self) -> str:
        return self.path

    @property
    def modified(self) -> str:
        return datetime.fromtimestamp(self.modified_ns / 1_000_000_000).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


@dataclass(frozen=True)
class FileSnapshot:
    root: str
    recursive: bool
    acquired_at: datetime
    records: tuple[FileRecord, ...]
    directories: int
    inaccessible: int
    vanished: int
    skipped_devices: int
    limited: bool
    cancelled: bool


def scan_folder(
    root: str | Path,
    recursive: bool = False,
    *,
    cancelled: Callable[[], bool] | None = None,
    progress: Callable[[int, int], None] | None = None,
    max_files: int = MAX_FILE_ROWS,
    max_directories: int = MAX_DIRECTORY_VISITS,
) -> FileSnapshot:
    """Inventory ordinary regular files; never follow links or cross devices.

    The caller must choose a scope explicitly. Fails if the selected root is
    not a real (non-symlink) directory. A partial result is labelled as such.
    """
    base = Path(root).expanduser().absolute()
    root_st = base.lstat()
    if not statmod.S_ISDIR(root_st.st_mode):
        raise ValueError("Selected scope is not a real directory (symbolic links are not followed).")
    if max_files < 1 or max_directories < 1:
        raise ValueError("Scan limits must be positive")
    pending = [base]
    records: list[FileRecord] = []
    dirs = inaccessible = vanished = boundaries = 0
    limited = interrupted = False
    seen: set[tuple[int, int]] = set()
    while pending:
        if cancelled and cancelled():
            interrupted = True
            break
        if dirs >= max_directories:
            limited = True
            break
        path = pending.pop()
        try:
            st = path.lstat()
        except FileNotFoundError:
            vanished += 1
            continue
        except OSError:
            inaccessible += 1
            continue
        if not statmod.S_ISDIR(st.st_mode) or statmod.S_ISLNK(st.st_mode):
            continue
        if st.st_dev != root_st.st_dev:
            boundaries += 1
            continue
        identity = (st.st_dev, st.st_ino)
        if identity in seen:
            continue
        seen.add(identity)
        dirs += 1
        try:
            with os.scandir(path) as stream:
                for entry in stream:
                    if cancelled and cancelled():
                        interrupted = True
                        break
                    if len(records) >= max_files:
                        limited = True
                        break
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        vanished += 1
                        continue
                    except OSError:
                        inaccessible += 1
                        continue
                    if statmod.S_ISLNK(info.st_mode):
                        continue
                    if info.st_dev != root_st.st_dev:
                        boundaries += 1
                        continue
                    if statmod.S_ISDIR(info.st_mode):
                        if recursive:
                            pending.append(Path(entry.path))
                        continue
                    if not statmod.S_ISREG(info.st_mode):
                        continue
                    name = entry.name
                    records.append(FileRecord(
                        path=entry.path, name=name,
                        extension=Path(name).suffix.lower().lstrip(".") or "—",
                        size=info.st_size,
                        modified_ns=info.st_mtime_ns,
                        permissions=statmod.filemode(info.st_mode),
                        inode=info.st_ino, device=info.st_dev, mode=info.st_mode,
                    ))
                    if progress and len(records) % 200 == 0:
                        progress(len(records), dirs)
        except FileNotFoundError:
            vanished += 1
        except OSError:
            inaccessible += 1
        if limited or interrupted:
            break
        if progress:
            progress(len(records), dirs)
    return FileSnapshot(str(base), bool(recursive), datetime.now().astimezone(), tuple(records), dirs,
                        inaccessible, vanished, boundaries, limited, interrupted)
