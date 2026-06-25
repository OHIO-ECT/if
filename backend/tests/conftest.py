"""Pytest setup: point the daemon at a throwaway tree in no-apply mode.

These env vars must be set before importing any izzy module, because izzy.config
reads them at import time. conftest is imported first, so this is the right place.
"""

import os
import pathlib
import tempfile

_T = tempfile.mkdtemp(prefix="izzy-pytest-")
os.environ.setdefault("IZZY_APPLY", "off")
os.environ.setdefault("IZZY_CONFIG_DIR", _T + "/config")
os.environ.setdefault("IZZY_VAR_DIR", _T + "/var")
os.environ.setdefault("IZZY_RUN_DIR", _T + "/run")
os.environ.setdefault("IZZY_RENDER_DIR", _T + "/render")
os.environ.setdefault(
    "IZZY_CONFIG_DEFAULTS",
    str(pathlib.Path(__file__).resolve().parents[2] / "config-defaults"),
)
