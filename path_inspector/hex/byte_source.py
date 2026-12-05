"""Read-only random-access byte source for LinSpectacles Hex Inspector.

The source descriptor is opened O_RDONLY. There is intentionally no write API.
ByteSource is the authority for source identity so inspection cannot silently
switch to a replacement pathname or read stale bytes. Source-alias helpers
support callers requiring output safety.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import errno
import hashlib
import os
import stat as statmod
import threading
from typing import Callable, Iterator

SOURCE_CHANGED_MESSAGE = "File changed on disk — Reload required."


class SourceChangedError(RuntimeError):
    """Raised when the pathname/file object no longer matches the open snapshot."""


@dataclass(frozen=True)
class SourceStat:
    device: int
    inode: int
    size: int
    mtime_ns: int
    mode: int

    @classmethod
    def from_stat(cls, st: os.stat_result) -> "SourceStat":
        return cls(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode)

    def identity_tuple(self) -> tuple[int, int, int, int]:
        return (self.device, self.inode, self.size, self.mtime_ns)


class ByteSource:
    """A regular file opened read-only for positional inspection."""
    def __init__(self, path: str | os.PathLike[str]):
        self.original_path = Path(path).expanduser().absolute()
        self.path = self.original_path  # Preserve Hex Inspector's symlink-non-following policy.
        self._fd: int | None = None
        self._stat: SourceStat | None = None
        self.used_noatime = False
        self._seek_lock = threading.RLock()
        self._open()

    def _open(self) -> None:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)  # Never block on a replaced FIFO.
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        noatime = getattr(os, "O_NOATIME", 0)
        fd = None
        if noatime:
            try:
                fd = os.open(self.path, flags | noatime)
                self.used_noatime = True
            except OSError as exc:
                fallbacks = {errno.EPERM, errno.EACCES, errno.EINVAL}
                for name in ("EOPNOTSUPP", "ENOTSUP"):
                    value = getattr(errno, name, None)
                    if value is not None:
                        fallbacks.add(value)
                if exc.errno not in fallbacks:
                    raise
        if fd is None:
            fd = os.open(self.path, flags)
        try:
            st = os.fstat(fd)
            if not statmod.S_ISREG(st.st_mode):
                raise ValueError("Hex Inspector opens regular files only; devices, pipes and sockets are refused.")
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        self._stat = SourceStat.from_stat(st)

    @property
    def snapshot(self) -> SourceStat:
        if self._stat is None:
            raise ValueError("ByteSource has no source snapshot")
        return self._stat

    @property
    def size(self) -> int:
        return 0 if self._stat is None else self._stat.size

    @property
    def mode(self) -> int:
        return 0 if self._stat is None else self._stat.mode

    @property
    def closed(self) -> bool:
        return self._fd is None

    def fileno(self) -> int:
        if self._fd is None:
            raise ValueError("ByteSource is closed")
        return self._fd

    def read(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0:
            raise ValueError("offset and length must be non-negative")
        if length == 0 or offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        # Hex Inspector checks before and after each non-empty read; do not
        # regress to Lite's caller-managed verification-only behaviour.
        self.verify_unchanged()
        if hasattr(os, "pread"):
            data = os.pread(self.fileno(), length, offset)
        else:
            # The descriptor remains O_RDONLY; serialize fallback seek/read.
            with self._seek_lock:
                os.lseek(self.fileno(), offset, os.SEEK_SET)
                data = os.read(self.fileno(), length)
        self.verify_unchanged()
        return data

    def iter_chunks(self, chunk_size: int = 1024 * 1024, *, start: int = 0) -> Iterator[tuple[int, bytes]]:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        pos = max(0, min(start, self.size))
        while pos < self.size:
            data = self.read(pos, min(chunk_size, self.size - pos))
            if not data:
                break
            yield pos, data
            pos += len(data)

    def sha256(self, chunk_size: int = 4 * 1024 * 1024, cancelled: Callable[[], bool] | None = None) -> str | None:
        digest = hashlib.sha256()
        for _, data in self.iter_chunks(chunk_size):
            if cancelled and cancelled():
                return None
            digest.update(data)
        return digest.hexdigest()

    def _matches_snapshot(self, st: os.stat_result) -> bool:
        return SourceStat.from_stat(st).identity_tuple() == self.snapshot.identity_tuple()

    def verify_unchanged(self) -> bool:
        """Require both the open file object and its pathname to match the snapshot.

        This catches ordinary in-place modification as well as a pathname being
        replaced while Hex Inspector still has the original inode open.
        """
        if self.closed:
            raise ValueError("ByteSource is closed")
        try:
            fd_stat = os.fstat(self.fileno())
            # A symlink must remain rejected, even if it points to the same
            # inode; the snapshot always represents a directly inventoried file.
            path_stat = os.stat(self.path, follow_symlinks=False)
        except OSError as exc:
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
        if (not statmod.S_ISREG(fd_stat.st_mode)
                or not statmod.S_ISREG(path_stat.st_mode)
                or not self._matches_snapshot(fd_stat)
                or not self._matches_snapshot(path_stat)):
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
        return True

    def changed_on_disk(self) -> bool:
        try:
            self.verify_unchanged()
            return False
        except (SourceChangedError, OSError, ValueError):
            return True

    def verified_clone(self) -> "ByteSource":
        """Open a new read-only descriptor only if it is the same source snapshot."""
        self.verify_unchanged()
        try:
            clone = type(self)(self.path)
        except (OSError, ValueError) as exc:
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
        try:
            if clone.snapshot.identity_tuple() != self.snapshot.identity_tuple():
                raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
            clone.verify_unchanged()
            self.verify_unchanged()
        except BaseException:
            clone.close()
            raise
        return clone

    def same_file(self, target: str | os.PathLike[str]) -> bool:
        """Return True when an existing target names the same inode as this source.

        For a non-existent target, reject the canonical source pathname itself.
        """
        target_path = Path(target).expanduser()
        try:
            st = os.stat(target_path, follow_symlinks=True)
        except FileNotFoundError:
            try:
                return target_path.resolve(strict=False) == self.path.resolve(strict=False)
            except OSError:
                return False
        except OSError:
            return False
        return (st.st_dev, st.st_ino) == (self.snapshot.device, self.snapshot.inode)

    def assert_distinct_target(self, target: str | os.PathLike[str]) -> Path:
        target_path = Path(target).expanduser()
        if self.same_file(target_path):
            raise ValueError("The export target cannot be the inspected source file or another link to it.")
        return target_path

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> "ByteSource":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
