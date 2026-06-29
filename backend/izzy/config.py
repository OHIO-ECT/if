"""Runtime paths and environment overrides for the Izzy daemon.

Every path is overridable by an environment variable so the whole daemon can run
unprivileged against a temp tree during development and testing. In particular
``IZZY_APPLY=off`` short-circuits the live-apply steps (nft -f / dnsmasq reload /
nmcli) so the validate -> render -> ``nft -c`` pipeline can be exercised on a
machine where touching the real firewall would be dangerous.
"""

from __future__ import annotations

import os
from pathlib import Path


def _path(env: str, default: str) -> Path:
    return Path(os.environ.get(env, default))


# --- The git-tracked config tree (single source of truth) -------------------
CONFIG_DIR: Path = _path("IZZY_CONFIG_DIR", "/etc/izzy/config")

# Seed tree shipped in the repo; used by setup.sh and dev harness to populate
# a fresh CONFIG_DIR. Resolved relative to this file's repo when present.
_repo_root = Path(__file__).resolve().parents[2]
CONFIG_DEFAULTS_DIR: Path = _path("IZZY_CONFIG_DEFAULTS", str(_repo_root / "config-defaults"))

# --- Runtime state (never tracked, regenerated per boot) --------------------
RUN_DIR: Path = _path("IZZY_RUN_DIR", "/run/izzy")
VAR_DIR: Path = _path("IZZY_VAR_DIR", "/var/lib/izzy")

SOCKET_PATH: Path = _path("IZZY_SOCKET", str(RUN_DIR / "izzy.sock"))
SESSION_SECRET_FILE: Path = RUN_DIR / "session.secret"
PENDING_CONFIRM_FILE: Path = RUN_DIR / "pending-confirm.json"

# --- Rendered build artifacts (never tracked) -------------------------------
RENDER_DIR: Path = _path("IZZY_RENDER_DIR", str(VAR_DIR / "rendered"))
NFT_RULESET_FILE: Path = RENDER_DIR / "izzy.nft"
DNSMASQ_CONF_FILE: Path = _path("IZZY_DNSMASQ_CONF", "/etc/dnsmasq.d/izzy.conf")
NM_CONN_DIR: Path = _path("IZZY_NM_CONN_DIR", "/etc/NetworkManager/system-connections")
SSHD_DROPIN_FILE: Path = _path("IZZY_SSHD_DROPIN", "/etc/ssh/sshd_config.d/00-izzy.conf")
# Jool NAT64: the live instance config (JSON, loaded with `jool file handle`) and the
# netfilter instance name the apply step adds/removes.
JOOL_CONFIG_FILE: Path = _path("IZZY_JOOL_CONFIG", "/etc/jool/izzy-nat64.json")
JOOL_INSTANCE: str = os.environ.get("IZZY_JOOL_INSTANCE", "izzy-nat64")

# --- Behaviour flags --------------------------------------------------------
# IZZY_APPLY=off  -> render + dry-check only, never touch live services.
APPLY_LIVE: bool = os.environ.get("IZZY_APPLY", "on").lower() not in {"off", "0", "false", "no"}

# The nft table name. inet family per the spec.
NFT_TABLE = "izzy"
NFT_FAMILY = "inet"

# Default commit-confirm dead-man timeout (seconds); overridable via settings.csv.
DEFAULT_COMMIT_CONFIRM_TIMEOUT = 120

# Log prefix used by per-rule nft `log` statements; the live log viewer greps this.
LOG_PREFIX = "IZZY"


def ensure_runtime_dirs() -> None:
    """Create the runtime/render directories if missing (idempotent)."""
    for d in (RUN_DIR, VAR_DIR, RENDER_DIR):
        d.mkdir(parents=True, exist_ok=True)
