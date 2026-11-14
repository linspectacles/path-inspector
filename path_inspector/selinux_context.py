#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles Path Inspector — SELinux File Context Check (ported from SELinux Inspector)
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later
"""Read-only selected-path comparison ported from SELinux Inspector 0.0.10.

No policy edits, no privilege escalation, no shell, and no automatic scanning.
"""

import os
import shutil
import subprocess


def _run(command, timeout=8):
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=timeout)


def _actual_context(path):
    ls_cmd = shutil.which("ls")
    if not ls_cmd:
        return "Unavailable", "ls command is not available."
    try:
        result = _run([ls_cmd, "-Zd", "--", path], timeout=8)
    except Exception as exc:
        return "Unavailable", str(exc)
    output = (result.stdout or result.stderr or "").strip()
    if result.returncode != 0 or not output:
        return "Unavailable", output or "Could not read current file context."
    return output.split(None, 1)[0], ""


def _expected_context(path):
    matchpathcon = shutil.which("matchpathcon")
    if not matchpathcon:
        return "Unavailable", "matchpathcon is not installed."
    try:
        result = _run([matchpathcon, "-n", path], timeout=8)
    except Exception as exc:
        return "Unavailable", str(exc)
    output = (result.stdout or result.stderr or "").strip()
    if result.returncode != 0 or not output:
        return "Unavailable", output or "No expected policy context was returned."
    return output.splitlines()[0].strip(), ""


def check_selinux_context(path):
    """Compare SELinux actual vs policy-expected label for one existing target."""
    path = os.path.abspath(os.path.expanduser(os.fspath(path)))
    if not os.path.lexists(path):
        raise FileNotFoundError(path)
    actual, actual_note = _actual_context(path)
    expected, expected_note = _expected_context(path)
    if actual != "Unavailable" and expected != "Unavailable":
        result = "Matches policy" if actual == expected else "Differs from policy expectation"
    else:
        result = "Comparison unavailable"
    return {
        "path": path,
        "actual_context": actual,
        "expected_context": expected,
        "result": result,
        "actual_note": actual_note,
        "expected_note": expected_note,
    }
