#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
from pathlib import Path
APPLETS_ROOT = Path(__file__).resolve().parent.parent
if str(APPLETS_ROOT) not in sys.path:
    sys.path.insert(0, str(APPLETS_ROOT))
from linspectacles_path_inspector.path_inspector.applet import run_standalone
if __name__ == "__main__":
    raise SystemExit(run_standalone())
