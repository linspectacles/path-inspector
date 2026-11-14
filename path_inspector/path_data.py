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
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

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


ELF_TYPE = {0: "None", 1: "Relocatable", 2: "Executable", 3: "Shared Object", 4: "Core"}
ELF_MACHINE = {
    0: "None", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
    62: "x86-64", 183: "AArch64", 243: "RISC-V", 258: "LoongArch",
}


def parse_elf(path: str) -> ElfInfo:
    try:
        with open(path, "rb", buffering=0) as f:
            ident = f.read(64)
            if len(ident) < 20 or ident[:4] != b"\x7fELF":
                return ElfInfo()
            cls = ident[4]
            data = ident[5]
            endian_prefix = "<" if data == 1 else ">" if data == 2 else ""
            if not endian_prefix or cls not in (1, 2):
                return ElfInfo(True, "ELF", "Unknown", "Unknown", "Unknown", "")
            etype, machine = struct.unpack_from(endian_prefix + "HH", ident, 16)
            if cls == 1:
                if len(ident) < 52: ident += f.read(52-len(ident))
                phoff = struct.unpack_from(endian_prefix + "I", ident, 28)[0]
                phentsize = struct.unpack_from(endian_prefix + "H", ident, 42)[0]
                phnum = struct.unpack_from(endian_prefix + "H", ident, 44)[0]
            else:
                if len(ident) < 64: ident += f.read(64-len(ident))
                phoff = struct.unpack_from(endian_prefix + "Q", ident, 32)[0]
                phentsize = struct.unpack_from(endian_prefix + "H", ident, 54)[0]
                phnum = struct.unpack_from(endian_prefix + "H", ident, 56)[0]
            build_id = ""
            if phoff and phentsize and phnum and phnum < 4096:
                for i in range(phnum):
                    f.seek(phoff + i * phentsize)
                    ph = f.read(phentsize)
                    try:
                        if cls == 1 and len(ph) >= 32:
                            p_type, p_offset, _v, _p, p_filesz, _m, _fl, _a = struct.unpack_from(endian_prefix + "IIIIIIII", ph, 0)
                        elif cls == 2 and len(ph) >= 56:
                            p_type, _flags, p_offset, _v, _p, p_filesz, _m, _a = struct.unpack_from(endian_prefix + "IIQQQQQQ", ph, 0)
                        else:
                            continue
                    except struct.error:
                        continue
                    if p_type != 4 or p_filesz <= 0 or p_filesz > 16 * 1024 * 1024:
                        continue
                    f.seek(p_offset)
                    notes = f.read(p_filesz)
                    off = 0
                    while off + 12 <= len(notes):
                        namesz, descsz, ntype = struct.unpack_from(endian_prefix + "III", notes, off)
                        off += 12
                        name = notes[off:off+namesz].rstrip(b"\0")
                        off += (namesz + 3) & ~3
                        desc = notes[off:off+descsz]
                        off += (descsz + 3) & ~3
                        if name == b"GNU" and ntype == 3:
                            build_id = desc.hex()
                            break
                    if build_id: break
            return ElfInfo(True, ELF_TYPE.get(etype, f"ELF type {etype}"), ELF_MACHINE.get(machine, f"Machine {machine}"), "ELF32" if cls == 1 else "ELF64", "Little endian" if data == 1 else "Big endian", build_id)
    except OSError:
        return ElfInfo()


def hash_file(path: str, algorithm: str = "sha256", cancel: Optional[Callable[[], bool]] = None) -> str:
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        while True:
            if cancel and cancel():
                raise InterruptedError("Cancelled")
            chunk = f.read(1024 * 1024)
            if not chunk: break
            h.update(chunk)
    return h.hexdigest()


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


def _rpm_package(path: str) -> PackageVerification:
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
    if expected and algo and statmod.S_ISREG(os.lstat(path).st_mode):
        try: verification = "Matches" if hash_file(path, algo) == expected.lower() else "Modified"
        except OSError as exc: verification = f"Read error ({exc})"
    return PackageVerification(pkg, version, "rpm database", verification, expected, algo)


def _dpkg_package(path: str) -> PackageVerification:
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
    if expected and statmod.S_ISREG(os.lstat(path).st_mode):
        try: verification = "Matches" if hash_file(path, "md5") == expected.lower() else "Modified"
        except OSError as exc: verification = f"Read error ({exc})"
    return PackageVerification(pkg, version, "dpkg database", verification, expected, "md5" if expected else "")


def package_verification(path: str) -> PackageVerification:
    # Prefer the native package family if its database/tool exists. Neither operation modifies package state.
    if shutil.which("rpm"):
        result = _rpm_package(path)
        if result.owner != "Not package-owned": return result
    if shutil.which("dpkg-query"):
        return _dpkg_package(path)
    return PackageVerification(provider="No supported package provider")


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
    regular = statmod.S_ISREG(st.st_mode)
    digest = ""
    if regular and do_hash:
        digest = hash_file(p, "sha256", cancel)
    elf = parse_elf(p) if regular else ElfInfo()
    pkg = package_verification(p) if regular and do_package else PackageVerification(verification="Not requested", provider="Not requested")
    _ss, selinux = read_selinux_context(p)
    _cs, caps = read_capabilities(p)
    try: xcount = len(os.listxattr(p, follow_symlinks=False))
    except OSError: xcount = 0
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
    out: list[tuple[str, str, str]] = []
    try: names = sorted(os.listxattr(path, follow_symlinks=False))
    except OSError as exc: return [("<error>", "", str(exc))]
    for name in names:
        try:
            data = os.getxattr(path, name, follow_symlinks=False)
            try:
                text = data.rstrip(b"\0").decode("utf-8")
                if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text): raise UnicodeError
                rendered = text
            except Exception:
                rendered = data.hex()
            out.append((name, str(len(data)), rendered))
        except OSError as exc:
            out.append((name, "", f"Read error: {exc}"))
    return out


def extract_strings(path: str, min_length: int = 4, max_bytes: int = 64 * 1024 * 1024,
                    max_strings: int = 5000, cancel: Optional[Callable[[], bool]] = None,
                    progress: Optional[Callable[[int, str], None]] = None) -> tuple[list[tuple[int, str]], bool]:
    result: list[tuple[int, str]] = []
    truncated = False
    offset = 0
    start = None
    buf = bytearray()
    with open(path, "rb") as f:
        remaining = max_bytes
        while remaining > 0:
            if cancel and cancel(): raise InterruptedError("Cancelled")
            chunk = f.read(min(1024 * 1024, remaining))
            if not chunk: break
            for b in chunk:
                printable = 32 <= b <= 126 or b == 9
                if printable:
                    if start is None: start = offset
                    buf.append(b)
                else:
                    if start is not None and len(buf) >= min_length:
                        result.append((start, buf.decode("ascii", "replace")))
                        if len(result) >= max_strings:
                            return result, True
                    start = None; buf.clear()
                offset += 1
            remaining -= len(chunk)
            if progress: progress(offset, path)
        if start is not None and len(buf) >= min_length and len(result) < max_strings:
            result.append((start, buf.decode("ascii", "replace")))
        if f.read(1): truncated = True
    return result, truncated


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
