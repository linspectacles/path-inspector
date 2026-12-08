#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

from __future__ import annotations

import grp
import hashlib
import os
import pwd
import re
import shutil
import stat as statmod
import struct
import subprocess
from dataclasses import dataclass, field
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

from .hex.byte_source import ByteSource, SourceChangedError, SOURCE_CHANGED_MESSAGE
from .elf_core import ELF_TYPE, ELF_MACHINE, parse_elf_header

CAP_NAMES = {
    0: "cap_chown", 1: "cap_dac_override", 2: "cap_dac_read_search", 3: "cap_fowner",
    4: "cap_fsetid", 5: "cap_kill", 6: "cap_setgid", 7: "cap_setuid", 8: "cap_setpcap",
    9: "cap_linux_immutable", 10: "cap_net_bind_service", 11: "cap_net_broadcast",
    12: "cap_net_admin", 13: "cap_net_raw", 14: "cap_ipc_lock", 15: "cap_ipc_owner",
    16: "cap_sys_module", 17: "cap_sys_rawio", 18: "cap_sys_chroot", 19: "cap_sys_ptrace",
    20: "cap_sys_pacct", 21: "cap_sys_admin", 22: "cap_sys_boot", 23: "cap_sys_nice",
    24: "cap_sys_resource", 25: "cap_sys_time", 26: "cap_sys_tty_config", 27: "cap_mknod",
    28: "cap_lease", 29: "cap_audit_write", 30: "cap_audit_control", 31: "cap_setfcap",
    32: "cap_mac_override", 33: "cap_mac_admin", 34: "cap_syslog", 35: "cap_wake_alarm",
    36: "cap_block_suspend", 37: "cap_audit_read", 38: "cap_perfmon", 39: "cap_bpf",
    40: "cap_checkpoint_restore",
}

ACL_USER_OBJ = 0x01
ACL_USER = 0x02
ACL_GROUP_OBJ = 0x04
ACL_GROUP = 0x08
ACL_MASK = 0x10
ACL_OTHER = 0x20
ACL_UNDEFINED_ID = 0xFFFFFFFF


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def mode_text(mode: int) -> str:
    return statmod.filemode(mode)


def object_type(mode: int) -> str:
    if statmod.S_ISREG(mode): return "File"
    if statmod.S_ISDIR(mode): return "Directory"
    if statmod.S_ISLNK(mode): return "Symlink"
    if statmod.S_ISCHR(mode): return "Character Device"
    if statmod.S_ISBLK(mode): return "Block Device"
    if statmod.S_ISFIFO(mode): return "FIFO"
    if statmod.S_ISSOCK(mode): return "Socket"
    return "Other"


def user_name(uid: int) -> str:
    try: return pwd.getpwuid(uid).pw_name
    except Exception: return str(uid)


def group_name(gid: int) -> str:
    try: return grp.getgrgid(gid).gr_name
    except Exception: return str(gid)


def allocated_bytes(st: os.stat_result) -> int:
    return int(getattr(st, "st_blocks", 0) or 0) * 512


@dataclass(frozen=True)
class TargetIdentity:
    path: str
    name: str
    object_type: str
    mode: int
    mode_text: str
    uid: int
    user: str
    gid: int
    group: str
    device_id: int
    inode: int
    hard_link_count: int
    apparent_bytes: int
    allocated_bytes: int
    symlink_target: str = ""
    target_exists: Optional[bool] = None
    acquired_at: datetime = field(default_factory=now_utc)


def inspect_identity(path: str | os.PathLike[str]) -> TargetIdentity:
    p = os.path.abspath(os.fspath(path))
    st = os.lstat(p)
    is_link = statmod.S_ISLNK(st.st_mode)
    link_target = ""
    target_exists: Optional[bool] = None
    if is_link:
        try: link_target = os.readlink(p)
        except OSError: link_target = "Unavailable"
        try: target_exists = os.path.exists(p)
        except OSError: target_exists = None
    return TargetIdentity(
        path=p,
        name=os.path.basename(p.rstrip(os.sep)) or p,
        object_type=object_type(st.st_mode),
        mode=st.st_mode,
        mode_text=mode_text(st.st_mode),
        uid=st.st_uid,
        user=user_name(st.st_uid),
        gid=st.st_gid,
        group=group_name(st.st_gid),
        device_id=st.st_dev,
        inode=st.st_ino,
        hard_link_count=st.st_nlink,
        apparent_bytes=st.st_size,
        allocated_bytes=allocated_bytes(st),
        symlink_target=link_target,
        target_exists=target_exists,
        acquired_at=now_utc(),
    )


@dataclass(frozen=True)
class AclEntry:
    tag: int
    perms: int
    ident: Optional[int]

    @property
    def perm_text(self) -> str:
        return "".join(("r" if self.perms & 4 else "-", "w" if self.perms & 2 else "-", "x" if self.perms & 1 else "-"))


@dataclass(frozen=True)
class AclResult:
    status: str
    entries: tuple[AclEntry, ...] = ()
    text: str = ""


def parse_posix_acl_blob(blob: bytes) -> tuple[AclEntry, ...]:
    if len(blob) < 4:
        raise ValueError("ACL xattr is too short")
    version = struct.unpack_from("<I", blob, 0)[0]
    if version != 0x0002:
        raise ValueError(f"Unsupported POSIX ACL version {version}")
    rest = blob[4:]
    if len(rest) % 8:
        raise ValueError("Malformed POSIX ACL entry data")
    out: list[AclEntry] = []
    for off in range(0, len(rest), 8):
        tag, perms, ident = struct.unpack_from("<HHI", rest, off)
        out.append(AclEntry(tag, perms & 0x7, None if ident == ACL_UNDEFINED_ID else ident))
    return tuple(out)


def _acl_entry_text(entry: AclEntry) -> str:
    if entry.tag == ACL_USER_OBJ: return f"user::{entry.perm_text}"
    if entry.tag == ACL_USER: return f"user:{entry.ident}:{entry.perm_text}"
    if entry.tag == ACL_GROUP_OBJ: return f"group::{entry.perm_text}"
    if entry.tag == ACL_GROUP: return f"group:{entry.ident}:{entry.perm_text}"
    if entry.tag == ACL_MASK: return f"mask::{entry.perm_text}"
    if entry.tag == ACL_OTHER: return f"other::{entry.perm_text}"
    return f"tag-{entry.tag}:{entry.ident if entry.ident is not None else ''}:{entry.perm_text}"


def read_posix_acl(path: str) -> AclResult:
    try:
        blob = os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
    except OSError as exc:
        # ENODATA/ENOATTR/EOPNOTSUPP are all normal "no ACL" outcomes for our purposes.
        if getattr(exc, "errno", None) in {getattr(os, "ENODATA", 61), 61, 93, 95}:
            return AclResult("none", (), "No extended POSIX ACL")
        if getattr(exc, "errno", None) in {13, 1}:
            return AclResult("access-denied", (), "Access denied")
        return AclResult("unavailable", (), f"Unavailable ({exc})")
    try:
        entries = parse_posix_acl_blob(blob)
        return AclResult("ok", entries, "; ".join(_acl_entry_text(e) for e in entries))
    except Exception as exc:
        return AclResult("malformed", (), f"Read error ({exc})")


def read_selinux_context(path: str) -> tuple[str, str]:
    try:
        value = os.getxattr(path, "security.selinux", follow_symlinks=False)
        return "ok", value.rstrip(b"\0").decode("utf-8", "replace")
    except OSError as exc:
        if getattr(exc, "errno", None) in {61, 93, 95}:
            return "none", "Not present"
        if getattr(exc, "errno", None) in {13, 1}:
            return "access-denied", "Access denied"
        return "unavailable", f"Unavailable ({exc})"


def decode_file_capabilities(blob: bytes) -> str:
    if len(blob) < 12:
        return blob.hex()
    magic_etc = struct.unpack_from("<I", blob, 0)[0]
    revision = magic_etc & 0xFF000000
    effective = bool(magic_etc & 0x1)
    words = 1 if revision == 0x01000000 else 2
    need = 4 + words * 8
    if len(blob) < need:
        return blob.hex()
    permitted = 0
    inheritable = 0
    for i in range(words):
        p, inh = struct.unpack_from("<II", blob, 4 + i * 8)
        permitted |= p << (32 * i)
        inheritable |= inh << (32 * i)
    names = []
    for num, name in CAP_NAMES.items():
        flags = ""
        if permitted & (1 << num): flags += "p"
        if inheritable & (1 << num): flags += "i"
        if effective and permitted & (1 << num): flags += "e"
        if flags: names.append(f"{name}+{flags}")
    rootid = ""
    if revision == 0x03000000 and len(blob) >= need + 4:
        rootid = f"; rootid={struct.unpack_from('<I', blob, need)[0]}"
    return (", ".join(names) if names else "Capability xattr present (no named bits decoded)") + rootid


def read_capabilities(path: str) -> tuple[str, str]:
    try:
        blob = os.getxattr(path, "security.capability", follow_symlinks=False)
        return "ok", decode_file_capabilities(blob)
    except OSError as exc:
        if getattr(exc, "errno", None) in {61, 93, 95}:
            return "none", "None"
        if getattr(exc, "errno", None) in {13, 1}:
            return "access-denied", "Access denied"
        return "unavailable", f"Unavailable ({exc})"


def _group_ids_for_user(name: str, primary_gid: int) -> set[int]:
    gids = {primary_gid}
    try:
        for g in grp.getgrall():
            if name in g.gr_mem:
                gids.add(g.gr_gid)
    except Exception:
        pass
    return gids


def account_info(account: str) -> tuple[int, str, int, set[int]]:
    text = str(account).strip()
    if not text:
        raise KeyError("Account is empty")
    try:
        if text.isdigit():
            pw = pwd.getpwuid(int(text))
        else:
            pw = pwd.getpwnam(text)
    except KeyError:
        raise KeyError(f"Account not found: {text}")
    return pw.pw_uid, pw.pw_name, pw.pw_gid, _group_ids_for_user(pw.pw_name, pw.pw_gid)


def _mode_perms(st: os.stat_result, uid: int, gids: set[int]) -> int:
    if uid == st.st_uid:
        return (st.st_mode >> 6) & 0x7
    if st.st_gid in gids:
        return (st.st_mode >> 3) & 0x7
    return st.st_mode & 0x7


def _acl_perms(st: os.stat_result, acl: AclResult, uid: int, gids: set[int]) -> int:
    if acl.status != "ok" or not acl.entries:
        return _mode_perms(st, uid, gids)
    by_tag: dict[int, list[AclEntry]] = {}
    for e in acl.entries:
        by_tag.setdefault(e.tag, []).append(e)
    mask = by_tag.get(ACL_MASK, [AclEntry(ACL_MASK, 7, None)])[0].perms
    if uid == st.st_uid and ACL_USER_OBJ in by_tag:
        return by_tag[ACL_USER_OBJ][0].perms
    for e in by_tag.get(ACL_USER, []):
        if e.ident == uid:
            return e.perms & mask
    group_union = 0
    matched = False
    if st.st_gid in gids and ACL_GROUP_OBJ in by_tag:
        group_union |= by_tag[ACL_GROUP_OBJ][0].perms
        matched = True
    for e in by_tag.get(ACL_GROUP, []):
        if e.ident in gids:
            group_union |= e.perms
            matched = True
    if matched:
        return group_union & mask
    if ACL_OTHER in by_tag:
        return by_tag[ACL_OTHER][0].perms
    return _mode_perms(st, uid, gids)


def _bool_text(value: bool) -> str:
    return "Yes" if value else "No"


@dataclass(frozen=True)
class AccessDecision:
    account: str
    uid: int
    read: bool
    write: bool
    execute: bool
    traverse: bool
    parent_traverse: bool
    evidence: str
    selinux_note: str = "SELinux context reported; SELinux policy decision is not evaluated by Path Inspector."


def evaluate_dac(path: str, account: str) -> AccessDecision:
    uid, name, primary_gid, gids = account_info(account)
    st = os.lstat(path)
    acl = read_posix_acl(path)
    perms = _acl_perms(st, acl, uid, gids)
    # Root gets DAC override for read/write; executing a regular file still requires an execute bit.
    if uid == 0:
        read = True
        write = True
        execute = statmod.S_ISDIR(st.st_mode) or bool(st.st_mode & 0o111)
    else:
        read, write, execute = bool(perms & 4), bool(perms & 2), bool(perms & 1)
    parent_ok = True
    parent_fail = ""
    p = Path(os.path.abspath(path)).parent
    while True:
        try:
            pst = os.lstat(p)
            pacl = read_posix_acl(str(p))
            pperm = _acl_perms(pst, pacl, uid, gids)
            pexec = True if uid == 0 else bool(pperm & 1)
            if not pexec:
                parent_ok = False
                parent_fail = str(p)
                break
        except OSError:
            parent_ok = False
            parent_fail = str(p)
            break
        if p.parent == p:
            break
        p = p.parent
    traverse = parent_ok and (execute if statmod.S_ISDIR(st.st_mode) else True)
    evidence = f"DAC/ACL calculation for UID {uid}; ACL: {acl.text}."
    if not parent_ok:
        evidence += f" Parent traversal failed at {parent_fail}."
    return AccessDecision(name, uid, read, write, execute, traverse, parent_ok, evidence)


@dataclass(frozen=True)
class AccessRecord:
    path: str
    name: str
    object_type: str
    owner: str
    group: str
    uid: int
    gid: int
    mode: str
    acl: str
    selinux: str
    capabilities: str
    dac_read: str = ""
    dac_write: str = ""
    dac_execute: str = ""
    dac_traverse: str = ""
    access_account: str = ""
    device_id: int = 0
    inode: int = 0
    hard_link_count: int = 0
    inaccessible: bool = False
    error: str = ""


def inspect_access(path: str, account: str | None = None) -> AccessRecord:
    p = os.path.abspath(path)
    st = os.lstat(p)
    acl = read_posix_acl(p)
    _ss, selinux = read_selinux_context(p)
    _cs, caps = read_capabilities(p)
    decision = None
    if account:
        try: decision = evaluate_dac(p, account)
        except Exception: decision = None
    return AccessRecord(
        path=p, name=os.path.basename(p.rstrip(os.sep)) or p, object_type=object_type(st.st_mode),
        owner=user_name(st.st_uid), group=group_name(st.st_gid), uid=st.st_uid, gid=st.st_gid,
        mode=mode_text(st.st_mode), acl=acl.text, selinux=selinux, capabilities=caps,
        dac_read=_bool_text(decision.read) if decision else "",
        dac_write=_bool_text(decision.write) if decision else "",
        dac_execute=_bool_text(decision.execute) if decision else "",
        dac_traverse=_bool_text(decision.traverse) if decision else "",
        access_account=decision.account if decision else "", device_id=st.st_dev,
        inode=st.st_ino, hard_link_count=st.st_nlink,
    )


def iter_tree(root: str, cancel: Optional[Callable[[], bool]] = None,
              stay_on_device: bool = True) -> Iterator[str]:
    root = os.path.abspath(root)
    root_st = os.lstat(root)
    root_dev = root_st.st_dev
    stack = [root]
    while stack:
        if cancel and cancel(): return
        current = stack.pop()
        yield current
        try:
            st = os.lstat(current)
        except OSError:
            continue
        if not statmod.S_ISDIR(st.st_mode) or statmod.S_ISLNK(st.st_mode):
            continue
        if stay_on_device and st.st_dev != root_dev:
            continue
        try:
            with os.scandir(current) as it:
                entries = sorted(list(it), key=lambda e: e.name.casefold(), reverse=True)
        except OSError:
            continue
        for e in entries:
            if cancel and cancel(): return
            try:
                est = e.stat(follow_symlinks=False)
            except OSError:
                yield e.path
                continue
            if statmod.S_ISDIR(est.st_mode) and not statmod.S_ISLNK(est.st_mode):
                if not stay_on_device or est.st_dev == root_dev:
                    stack.append(e.path)
                else:
                    yield e.path
            else:
                yield e.path


def scan_access(root: str, account: str | None = None,
                cancel: Optional[Callable[[], bool]] = None,
                progress: Optional[Callable[[int, str], None]] = None,
                stay_on_device: bool = True) -> tuple[list[AccessRecord], dict[str, int]]:
    records: list[AccessRecord] = []
    counts = {"examined": 0, "inaccessible": 0, "vanished": 0, "errors": 0}
    for p in iter_tree(root, cancel, stay_on_device=stay_on_device):
        if cancel and cancel(): break
        counts["examined"] += 1
        try:
            records.append(inspect_access(p, account))
        except FileNotFoundError:
            counts["vanished"] += 1
        except PermissionError:
            counts["inaccessible"] += 1
            records.append(AccessRecord(p, os.path.basename(p), "Unavailable", "", "", 0, 0, "", "", "", "", inaccessible=True, error="Access denied"))
        except OSError as exc:
            counts["errors"] += 1
            records.append(AccessRecord(p, os.path.basename(p), "Unavailable", "", "", 0, 0, "", "", "", "", error=str(exc)))
        if progress and counts["examined"] % 50 == 0:
            progress(counts["examined"], p)
    return records, counts


@dataclass(frozen=True)
class ElfInfo:
    is_elf: bool = False
    elf_type: str = "Not ELF"
    architecture: str = ""
    elf_class: str = ""
    endian: str = ""
    build_id: str = ""


def _integrity_stat_key(st: os.stat_result) -> tuple[int, int, int, int, int, int]:
    """Identity and observed content/metadata change indicators for one object."""
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class VerifiedIntegritySource:
    """One defensively opened read-only file for all Integrity byte operations.

    ByteSource guards the descriptor and pathname before/after every read. The
    Integrity wrapper additionally checks ctime and the identity observed at
    enumeration, so replacement or in-place metadata changes invalidate the
    whole operation, including package-backed comparisons.
    """

    def __init__(self, path: str, initial_stat: os.stat_result | None = None):
        self.path = os.path.abspath(os.fspath(path))
        st = initial_stat if initial_stat is not None else os.lstat(self.path)
        if not statmod.S_ISREG(st.st_mode):
            raise ValueError("Integrity byte inspection requires a regular file")
        self._initial = _integrity_stat_key(st)
        try:
            self.source = ByteSource(self.path)
        except (OSError, ValueError) as exc:
            # If an enumerated regular path became another object (including
            # a symlink/FIFO), report source change rather than aborting the
            # whole recursive inspection with an unclassified ValueError.
            try:
                current = os.stat(self.path, follow_symlinks=False)
            except OSError:
                current = None
            if current is None and isinstance(exc, (FileNotFoundError, PermissionError)):
                raise  # Preserve vanished/inaccessible recursive scan accounting.
            if current is None or _integrity_stat_key(current) != self._initial:
                raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
            raise
        try:
            self.verify()
        except BaseException:
            self.source.close()
            raise

    def __enter__(self) -> "VerifiedIntegritySource":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.source.close()

    def verify(self, cancel: Optional[Callable[[], bool]] = None) -> None:
        if cancel is not None and cancel():
            raise InterruptedError("Cancelled")
        self.source.verify_unchanged()
        try:
            fd_st = os.fstat(self.source.fileno())
            path_st = os.stat(self.path, follow_symlinks=False)
        except OSError as exc:
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
        if (_integrity_stat_key(fd_st) != self._initial
                or _integrity_stat_key(path_st) != self._initial
                or not statmod.S_ISREG(path_st.st_mode)):
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
        if cancel is not None and cancel():
            raise InterruptedError("Cancelled")

    def read_at(self, offset: int, length: int) -> bytes:
        self.verify()
        data = self.source.read(offset, length)
        self.verify()
        return data

    def digest(self, algorithm: str, cancel: Optional[Callable[[], bool]] = None) -> str:
        h = hashlib.new(algorithm)
        pos = 0
        self.verify(cancel)
        while pos < self.source.size:
            self.verify(cancel)
            data = self.read_at(pos, min(1024 * 1024, self.source.size - pos))
            if not data:
                raise OSError("Incomplete file read during hashing")
            h.update(data)
            pos += len(data)
        self.verify(cancel)
        if pos != self.source.size:
            raise OSError("Incomplete file read during hashing")
        return h.hexdigest()


class _VerifiedSeekReader:
    """Seek/read adapter preserving the existing ELF parser's byte semantics."""
    def __init__(self, source: VerifiedIntegritySource):
        self.source = source
        self.position = 0

    def read(self, length: int) -> bytes:
        result = self.source.read_at(self.position, length)
        self.position += len(result)
        return result

    def seek(self, offset: int) -> None:
        self.position = offset


def parse_elf(path: str, *, source: VerifiedIntegritySource | None = None) -> ElfInfo:
    # Integrity keeps its verified-source contract and GNU Build ID parser;
    # the shared pure parser is the authority for header interpretations.
    try:
        with nullcontext(_VerifiedSeekReader(source)) if source is not None else open(path, "rb", buffering=0) as f:
            file_size = source.source.size if source is not None else os.fstat(f.fileno()).st_size
            header_bytes = f.read(64)
            header = parse_elf_header(header_bytes, file_size=file_size)
            if header.status == "needs_section_zero":
                f.seek(header.section_zero_offset)
                entry_zero = f.read(header.section_zero_entry_size)
                header = parse_elf_header(header_bytes, file_size=file_size,
                                          section_zero=entry_zero)
            if header.status == "not_elf":
                return ElfInfo()
            if header.status == "invalid":
                return ElfInfo(True, f"Invalid ELF: {header.reason}")

            cls = header.elf_class
            prefix = header.endian_prefix
            phoff = header.program_header_offset
            phentsize = header.program_header_entry_size
            phnum = header.program_header_count
            build_id = ""
            # Keep the established 4096-entry / 16 MiB note bounds, but read
            # only the minimum entry bytes needed for GNU note discovery.
            if phoff and phnum and phnum < 4096:
                entry_length = 32 if cls == 1 else 56
                for i in range(phnum):
                    f.seek(phoff + i * phentsize)
                    ph = f.read(entry_length)
                    if len(ph) != entry_length:
                        break
                    if cls == 1:
                        p_type, p_offset, _v, _p, p_filesz, _m, _fl, _a = struct.unpack_from(prefix + "IIIIIIII", ph, 0)
                    else:
                        p_type, _flags, p_offset, _v, _p, p_filesz, _m, _a = struct.unpack_from(prefix + "IIQQQQQQ", ph, 0)
                    if (p_type != 4 or p_filesz <= 0 or p_filesz > 16 * 1024 * 1024
                            or p_offset + p_filesz > file_size):
                        continue
                    f.seek(p_offset)
                    notes = f.read(p_filesz)
                    if len(notes) != p_filesz:
                        continue
                    off = 0
                    while off + 12 <= len(notes):
                        namesz, descsz, ntype = struct.unpack_from(prefix + "III", notes, off)
                        name_start = off + 12
                        name_end = name_start + namesz
                        desc_start = name_start + ((namesz + 3) & ~3)
                        desc_end = desc_start + descsz
                        next_note = desc_start + ((descsz + 3) & ~3)
                        if (name_end > len(notes) or desc_end > len(notes)
                                or next_note > len(notes)):
                            break  # Malformed note cannot supply a valid Build ID.
                        name = notes[name_start:name_end].rstrip(b"\0")
                        desc = notes[desc_start:desc_end]
                        if name == b"GNU" and ntype == 3:
                            build_id = desc.hex()
                            break
                        off = next_note
                    if build_id:
                        break
            return ElfInfo(True, header.object_type, header.architecture,
                           "ELF32" if cls == 1 else "ELF64", header.byte_order, build_id)
    except OSError:
        if source is not None:
            raise  # Failed verified reads must never be reported as "Not ELF".
        return ElfInfo()


def hash_file(path: str, algorithm: str = "sha256", cancel: Optional[Callable[[], bool]] = None,
              *, source: VerifiedIntegritySource | None = None) -> str:
    """Hash the same verified source used by ELF and package inspection."""
    if source is not None:
        return source.digest(algorithm, cancel)
    with VerifiedIntegritySource(path) as opened:
        return opened.digest(algorithm, cancel)


@dataclass(frozen=True)
class PackageVerification:
    owner: str = "Not package-owned"
    version: str = ""
    provider: str = "None"
    verification: str = "Not applicable"
    expected_digest: str = ""
    digest_algorithm: str = ""


def _run_ro(args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout, check=False)


def _rpm_package(path: str, *, source: VerifiedIntegritySource | None = None,
                 cancel: Optional[Callable[[], bool]] = None) -> PackageVerification:
    if source is not None: source.verify(cancel)
    rpm = shutil.which("rpm")
    if not rpm: return PackageVerification(provider="rpm unavailable")
    query_path = path
    q = _run_ro([rpm, "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n", query_path])
    if q.returncode != 0 or not q.stdout.strip():
        real = os.path.realpath(path)
        if real != path:
            query_path = real
            q = _run_ro([rpm, "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n", query_path])
    if q.returncode != 0 or not q.stdout.strip():
        return PackageVerification(provider="rpm", verification="Not package-owned")
    parts = q.stdout.strip().split("\t")
    pkg = parts[0]
    version = " ".join(parts[1:])
    algo_q = _run_ro([rpm, "-q", "--qf", "%{FILEDIGESTALGO}\n", pkg])
    algo_num = algo_q.stdout.strip() if algo_q.returncode == 0 else ""
    algo_map = {"1": "md5", "2": "sha1", "8": "sha256", "9": "sha384", "10": "sha512", "11": "sha224"}
    algo = algo_map.get(algo_num, "")
    dump = _run_ro([rpm, "-q", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\n]", pkg], timeout=30)
    expected = ""
    if dump.returncode == 0:
        for line in dump.stdout.splitlines():
            try: fn, dg = line.split("\t", 1)
            except ValueError: continue
            if os.path.normpath(fn) in {os.path.normpath(path), os.path.normpath(query_path)}:
                expected = dg.strip(); break
    verification = "No stored file digest"
    if expected and algo and (source is not None or statmod.S_ISREG(os.lstat(path).st_mode)):
        try: verification = "Matches" if hash_file(path, algo, cancel, source=source) == expected.lower() else "Modified"
        except OSError as exc:
            if source is not None: raise
            verification = f"Read error ({exc})"
    if source is not None: source.verify(cancel)
    return PackageVerification(pkg, version, "rpm database", verification, expected, algo)


def _dpkg_package(path: str, *, source: VerifiedIntegritySource | None = None,
                  cancel: Optional[Callable[[], bool]] = None) -> PackageVerification:
    if source is not None: source.verify(cancel)
    dpkg = shutil.which("dpkg-query")
    if not dpkg: return PackageVerification(provider="dpkg unavailable")
    query_path = path
    q = _run_ro([dpkg, "-S", query_path])
    if q.returncode != 0 or not q.stdout.strip():
        real = os.path.realpath(path)
        if real != path:
            query_path = real
            q = _run_ro([dpkg, "-S", query_path])
    if q.returncode != 0 or not q.stdout.strip():
        return PackageVerification(provider="dpkg", verification="Not package-owned")
    pkg = q.stdout.split(": ", 1)[0].splitlines()[0].strip()
    ver = _run_ro([dpkg, "-W", "-f=${Version}\t${Architecture}\n", pkg])
    version = ver.stdout.strip() if ver.returncode == 0 else ""
    base_pkg = pkg.split(":", 1)[0]
    candidates = [Path("/var/lib/dpkg/info") / f"{pkg}.md5sums", Path("/var/lib/dpkg/info") / f"{base_pkg}.md5sums"]
    expected = ""
    rel = query_path.lstrip("/")
    for md5_path in candidates:
        try:
            for line in md5_path.read_text(errors="replace").splitlines():
                if "  " not in line: continue
                digest, name = line.split("  ", 1)
                if name == rel:
                    expected = digest.strip(); break
        except OSError:
            continue
        if expected: break
    if not expected:
        conf = _run_ro([dpkg, "-W", "-f=${Conffiles}\n", pkg])
        if conf.returncode == 0:
            for line in conf.stdout.splitlines():
                fields = line.strip().split()
                if len(fields) >= 2 and os.path.normpath(fields[0]) in {os.path.normpath(path), os.path.normpath(query_path)}:
                    expected = fields[1]; break
    verification = "No stored file digest"
    if expected and (source is not None or statmod.S_ISREG(os.lstat(path).st_mode)):
        try: verification = "Matches" if hash_file(path, "md5", cancel, source=source) == expected.lower() else "Modified"
        except OSError as exc:
            if source is not None: raise
            verification = f"Read error ({exc})"
    if source is not None: source.verify(cancel)
    return PackageVerification(pkg, version, "dpkg database", verification, expected, "md5" if expected else "")


def package_verification(path: str, *, source: VerifiedIntegritySource | None = None,
                         cancel: Optional[Callable[[], bool]] = None) -> PackageVerification:
    # Native package providers remain authoritative; file digests share one
    # verified descriptor instead of independently reopening the pathname.
    if source is not None: source.verify(cancel)
    if shutil.which("rpm"):
        result = _rpm_package(path, source=source, cancel=cancel)
        if result.owner != "Not package-owned":
            if source is not None: source.verify(cancel)
            return result
    if shutil.which("dpkg-query"):
        result = _dpkg_package(path, source=source, cancel=cancel)
    else:
        result = PackageVerification(provider="No supported package provider")
    if source is not None: source.verify(cancel)
    return result


@dataclass(frozen=True)
class IntegrityRecord:
    path: str
    name: str
    object_type: str
    sha256: str
    elf_type: str
    architecture: str
    build_id: str
    package_owner: str
    package_version: str
    package_verification: str
    package_provider: str
    selinux: str
    capabilities: str
    xattr_count: int
    device_id: int
    inode: int
    hard_link_count: int
    apparent_bytes: int
    error: str = ""


def inspect_integrity(path: str, do_hash: bool = True, do_package: bool = True,
                      cancel: Optional[Callable[[], bool]] = None) -> IntegrityRecord:
    p = os.path.abspath(path)
    st = os.lstat(p)
    initial_identity = _integrity_stat_key(st)
    regular = statmod.S_ISREG(st.st_mode)
    digest = ""
    if regular:
        with VerifiedIntegritySource(p, initial_stat=st) as source:
            if do_hash:
                digest = hash_file(p, "sha256", cancel, source=source)
            elf = parse_elf(p, source=source)
            pkg = (package_verification(p, source=source, cancel=cancel) if do_package
                   else PackageVerification(verification="Not requested", provider="Not requested"))
            _ss, selinux = read_selinux_context(p)
            _cs, caps = read_capabilities(p)
            try: xcount = len(os.listxattr(p, follow_symlinks=False))
            except OSError: xcount = 0
            source.verify(cancel)
    else:
        if cancel and cancel(): raise InterruptedError("Cancelled")
        elf = ElfInfo()
        pkg = PackageVerification(verification="Not requested", provider="Not requested")
        _ss, selinux = read_selinux_context(p)
        _cs, caps = read_capabilities(p)
        try: xcount = len(os.listxattr(p, follow_symlinks=False))
        except OSError: xcount = 0
    try:
        final_identity = _integrity_stat_key(os.lstat(p))
    except OSError as exc:
        raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
    if final_identity != initial_identity:
        raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
    if cancel and cancel(): raise InterruptedError("Cancelled")
    return IntegrityRecord(
        p, os.path.basename(p.rstrip(os.sep)) or p, object_type(st.st_mode), digest,
        elf.elf_type, elf.architecture, elf.build_id, pkg.owner, pkg.version,
        pkg.verification, pkg.provider, selinux, caps, xcount, st.st_dev, st.st_ino,
        st.st_nlink, st.st_size,
    )


def scan_integrity(root: str, do_hash: bool = True, do_package: bool = False,
                   cancel: Optional[Callable[[], bool]] = None,
                   progress: Optional[Callable[[int, str], None]] = None,
                   stay_on_device: bool = True) -> tuple[list[IntegrityRecord], dict[str, int]]:
    records: list[IntegrityRecord] = []
    counts = {"examined": 0, "verified": 0, "inaccessible": 0, "vanished": 0, "errors": 0}
    for p in iter_tree(root, cancel, stay_on_device=stay_on_device):
        if cancel and cancel(): break
        counts["examined"] += 1
        try:
            rec = inspect_integrity(p, do_hash=do_hash, do_package=do_package, cancel=cancel)
            records.append(rec)
            counts["verified"] += 1
        except InterruptedError:
            break
        except SourceChangedError:
            counts["errors"] += 1
        except FileNotFoundError:
            counts["vanished"] += 1
        except PermissionError:
            counts["inaccessible"] += 1
        except OSError:
            counts["errors"] += 1
        if progress and counts["examined"] % 20 == 0:
            progress(counts["examined"], p)
    return records, counts


def read_xattrs(path: str) -> list[tuple[str, str, str]]:
    """Read one object's xattrs; never mix attributes from replaced paths.

    A regular file is inspected via a descriptor when ordinary read access
    permits it. Other objects (notably symlinks) and unreadable regular files
    use the existing non-following pathname API with identity checks around
    every operation. Inaccessible attributes remain explicit errors.
    """
    path = os.path.abspath(os.fspath(path))
    try:
        initial = _integrity_stat_key(os.lstat(path))
    except OSError as exc:
        return [("<error>", "", str(exc))]

    def check_path() -> None:
        try:
            current = os.lstat(path)
        except OSError as exc:
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE) from exc
        if _integrity_stat_key(current) != initial:
            raise SourceChangedError(SOURCE_CHANGED_MESSAGE)

    def render_value(data: bytes) -> str:
        # NUL is data, including at the end of a UTF-8-looking value.
        # Never remove it just to force a text representation.
        if b"\0" not in data:
            try:
                value = data.decode("utf-8")
                if all(ord(ch) >= 32 or ch in "\t\n\r" for ch in value):
                    return value
            except UnicodeDecodeError:
                pass
        return data.hex()

    def collect(target: str | int, verify: Callable[[], None]) -> list[tuple[str, str, str]]:
        verify()
        if isinstance(target, int):
            names = sorted(os.listxattr(target))
        else:
            names = sorted(os.listxattr(target, follow_symlinks=False))
        verify()
        entries: list[tuple[str, str, str]] = []
        for name in names:
            verify()
            try:
                data = (os.getxattr(target, name) if isinstance(target, int)
                        else os.getxattr(target, name, follow_symlinks=False))
            except OSError as exc:
                verify()
                entries.append((name, "", f"Read error: {exc}"))
            else:
                verify()
                entries.append((name, str(len(data)), render_value(data)))
        verify()
        return entries

    fd: int | None = None
    try:
        if statmod.S_ISREG(initial[2]):
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(path, flags)
            except PermissionError:
                # Path-based xattr access may work even without read access.
                check_path()
            except OSError:
                check_path()
                raise
            if fd is not None:
                def check_descriptor() -> None:
                    check_path()
                    if _integrity_stat_key(os.fstat(fd)) != initial:
                        raise SourceChangedError(SOURCE_CHANGED_MESSAGE)
                check_descriptor()
                try:
                    return collect(fd, check_descriptor)
                except (TypeError, ValueError, NotImplementedError):
                    # Some Python/filesystem combinations lack fd xattr support.
                    check_descriptor()
                except OSError as exc:
                    if exc.errno not in (9, 38, 95, 45):
                        raise
                    check_descriptor()
                finally:
                    os.close(fd)
                    fd = None
        return collect(path, check_path)
    except (OSError, ValueError, SourceChangedError) as exc:
        # Never publish partial results after a source identity failure.
        return [("<error>", "", str(exc))]
    finally:
        if fd is not None:
            os.close(fd)


def extract_strings(path: str, min_length: int = 4, max_bytes: int = 64 * 1024 * 1024,
                    max_strings: int = 5000, cancel: Optional[Callable[[], bool]] = None,
                    progress: Optional[Callable[[int, str], None]] = None) -> tuple[list[tuple[int, str]], bool]:
    """Bounded ASCII previews from the verified file (no unbounded runs).

    Each result retains the original offset; ordinary <=512-byte strings
    retain their original display text. Strings crossing the scan limit are
    labelled as partial observations rather than given an invented length.
    """
    preview_limit = 512
    result: list[tuple[int, str]] = []
    pos = 0
    start: int | None = None
    observed_length = 0
    preview = bytearray()

    def finish(*, partial: bool = False) -> bool:
        nonlocal start, observed_length
        if start is not None and observed_length >= min_length:
            text = preview.decode("ascii")
            if partial:
                text += f"… [partial preview; at least {observed_length} bytes observed; scan limit reached]"
            elif observed_length > preview_limit:
                text += f"… [preview; {observed_length} bytes observed]"
            result.append((start, text))
        start = None
        observed_length = 0
        preview.clear()
        return len(result) >= max_strings

    with VerifiedIntegritySource(path) as source:
        stop_at = min(max(0, int(max_bytes)), source.source.size)
        while pos < stop_at:
            source.verify(cancel)
            data = source.read_at(pos, min(1024 * 1024, stop_at - pos))
            if not data:
                raise OSError("Incomplete file read during Strings inspection")
            for b in data:
                if 32 <= b <= 126 or b == 9:
                    if start is None:
                        start = pos
                    observed_length += 1
                    if len(preview) < preview_limit:
                        preview.append(b)
                elif start is not None:
                    if finish():
                        source.verify(cancel)
                        return result, True
                pos += 1
            if progress:
                progress(pos, path)
        if start is not None:
            finish(partial=pos < source.source.size)
        source.verify(cancel)
        return result, (pos < source.source.size or len(result) >= max_strings)


def find_hard_links(target_path: str, scope_root: str,
                    cancel: Optional[Callable[[], bool]] = None,
                    progress: Optional[Callable[[int, str], None]] = None) -> tuple[list[str], dict[str, int]]:
    target = os.lstat(target_path)
    key = (target.st_dev, target.st_ino)
    matches: list[str] = []
    counts = {"examined": 0, "inaccessible": 0, "vanished": 0}
    for p in iter_tree(scope_root, cancel, stay_on_device=True):
        if cancel and cancel(): break
        counts["examined"] += 1
        try:
            st = os.lstat(p)
            if (st.st_dev, st.st_ino) == key:
                matches.append(os.path.abspath(p))
        except FileNotFoundError: counts["vanished"] += 1
        except PermissionError: counts["inaccessible"] += 1
        except OSError: pass
        if progress and counts["examined"] % 100 == 0: progress(counts["examined"], p)
    return sorted(set(matches)), counts


@dataclass
class UsageNode:
    path: str
    name: str
    object_type: str
    device_id: int
    inode: int
    hard_link_count: int
    apparent_bytes: int
    allocated_bytes: int
    recursive_apparent_bytes: int = 0
    recursive_allocated_bytes: int = 0
    files: int = 0
    directories: int = 0
    symlinks: int = 0
    other: int = 0
    inaccessible: int = 0
    vanished: int = 0
    hard_link_duplicates: int = 0
    boundary: bool = False
    error: str = ""


@dataclass(frozen=True)
class UsageSnapshot:
    root: str
    root_device: int
    root_apparent_bytes: int
    root_allocated_bytes: int
    children: tuple[UsageNode, ...]
    examined: int
    inaccessible: int
    vanished: int
    errors: int
    hard_link_duplicates: int
    acquired_at: datetime
    complete: bool


def scan_usage(root: str, cancel: Optional[Callable[[], bool]] = None,
               progress: Optional[Callable[[int, str], None]] = None) -> UsageSnapshot:
    root = os.path.abspath(root)
    root_st = os.lstat(root)
    root_dev = root_st.st_dev
    examined = 0; inaccessible = 0; vanished = 0; errors = 0; duplicate_count = 0
    seen_alloc_inodes: set[tuple[int, int]] = set()

    def own_alloc(st: os.stat_result) -> tuple[int, bool]:
        nonlocal duplicate_count
        value = allocated_bytes(st)
        if statmod.S_ISREG(st.st_mode) and st.st_nlink > 1:
            key = (st.st_dev, st.st_ino)
            if key in seen_alloc_inodes:
                duplicate_count += 1
                return 0, True
            seen_alloc_inodes.add(key)
        return value, False

    def walk(path: str, is_root: bool = False) -> UsageNode:
        nonlocal examined, inaccessible, vanished, errors
        if cancel and cancel(): raise InterruptedError("Cancelled")
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            vanished += 1
            return UsageNode(path, os.path.basename(path), "Unavailable", 0, 0, 0, 0, 0, vanished=1, error="Vanished during scan")
        except PermissionError:
            inaccessible += 1
            return UsageNode(path, os.path.basename(path), "Unavailable", 0, 0, 0, 0, 0, inaccessible=1, error="Access denied")
        except OSError as exc:
            errors += 1
            return UsageNode(path, os.path.basename(path), "Unavailable", 0, 0, 0, 0, 0, error=str(exc))
        examined += 1
        if progress and examined % 50 == 0: progress(examined, path)
        typ = object_type(st.st_mode)
        alloc, was_dup = own_alloc(st)
        node = UsageNode(path, os.path.basename(path.rstrip(os.sep)) or path, typ, st.st_dev, st.st_ino, st.st_nlink,
                         st.st_size, alloc, st.st_size, alloc, hard_link_duplicates=1 if was_dup else 0)
        if statmod.S_ISLNK(st.st_mode): node.symlinks = 1; return node
        if statmod.S_ISREG(st.st_mode): node.files = 1; return node
        if not statmod.S_ISDIR(st.st_mode): node.other = 1; return node
        node.directories = 1
        if not is_root and st.st_dev != root_dev:
            node.boundary = True
            return node
        try:
            with os.scandir(path) as it:
                entries = sorted(list(it), key=lambda e: e.name.casefold())
        except PermissionError:
            node.inaccessible += 1; inaccessible += 1; return node
        except FileNotFoundError:
            node.vanished += 1; vanished += 1; return node
        except OSError as exc:
            node.error = str(exc); errors += 1; return node
        for entry in entries:
            if cancel and cancel(): raise InterruptedError("Cancelled")
            child = walk(entry.path, False)
            node.recursive_apparent_bytes += child.recursive_apparent_bytes
            node.recursive_allocated_bytes += child.recursive_allocated_bytes
            node.files += child.files
            node.directories += child.directories
            node.symlinks += child.symlinks
            node.other += child.other
            node.inaccessible += child.inaccessible
            node.vanished += child.vanished
            node.hard_link_duplicates += child.hard_link_duplicates
        return node

    if not statmod.S_ISDIR(root_st.st_mode):
        node = walk(root, True)
        return UsageSnapshot(root, root_dev, node.recursive_apparent_bytes, node.recursive_allocated_bytes,
                             (node,), examined, inaccessible, vanished, errors, duplicate_count, now_utc(), True)

    # We scan children separately so the UI naturally exposes exactly one level while each row has recursive totals.
    children: list[UsageNode] = []
    root_own_alloc, _ = own_alloc(root_st)
    root_apparent = root_st.st_size
    root_alloc = root_own_alloc
    examined = 1
    try:
        with os.scandir(root) as it:
            entries = sorted(list(it), key=lambda e: e.name.casefold())
    except PermissionError:
        inaccessible += 1
        return UsageSnapshot(root, root_dev, root_apparent, root_alloc, (), examined, inaccessible, vanished, errors, duplicate_count, now_utc(), True)
    for entry in entries:
        if cancel and cancel(): raise InterruptedError("Cancelled")
        child = walk(entry.path, False)
        children.append(child)
        root_apparent += child.recursive_apparent_bytes
        root_alloc += child.recursive_allocated_bytes
    return UsageSnapshot(root, root_dev, root_apparent, root_alloc, tuple(children), examined, inaccessible, vanished, errors, duplicate_count, now_utc(), True)


def format_bytes(value: int | None) -> str:
    if value is None: return "Unavailable"
    n = float(value)
    units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
    idx = 0
    while abs(n) >= 1024 and idx < len(units)-1:
        n /= 1024; idx += 1
    if idx == 0: return f"{int(n)} B"
    return f"{n:.2f} {units[idx]}"
