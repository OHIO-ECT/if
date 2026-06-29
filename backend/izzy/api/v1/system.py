"""Observability: live counters, compiled ruleset, conntrack table, log tail.

This is the core teaching loop made visible: a CSV row -> a compiled nft statement
-> a live hit counter, all surfaced together. Each endpoint degrades gracefully
(returns empty/None) when the underlying tool is unavailable, e.g. in dev mode.
"""

from __future__ import annotations

import json
import subprocess

from fastapi import APIRouter, Depends

from ... import config
from ...apply import get_engine
from ...store import CsvStore
from .auth import require_auth

router = APIRouter(prefix="/system", tags=["system"], dependencies=[Depends(require_auth)])


def _run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return p.returncode, p.stdout, p.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return 127, "", "tool unavailable"


@router.get("/counters")
def counters() -> dict:
    """Map rule-id (from the nft `comment`) -> live {packets, bytes}.

    Uses the comment, not the nft handle, because handles are reassigned on every
    reload while our authored comment is stable.
    """
    rc, out, _ = _run(["nft", "-j", "list", "ruleset"])
    result: dict[str, dict] = {}
    if rc != 0:
        return result
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return result
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule or rule.get("table") != config.NFT_TABLE:
            continue
        comment = rule.get("comment")
        if not comment:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                result[comment] = {
                    "packets": expr["counter"].get("packets", 0),
                    "bytes": expr["counter"].get("bytes", 0),
                }
    return result


@router.get("/ruleset")
def ruleset() -> dict:
    """The compiled ruleset shown beside the CSV (transparency principle).

    `rendered` is what the current tree compiles to; `live` is what nft is actually
    enforcing (None if unavailable).
    """
    engine = get_engine()
    bundle = engine.load_bundle()
    rendered = engine.render(bundle).nft
    rc, out, _ = _run(["nft", "list", "ruleset"])
    return {"rendered": rendered, "live": out if rc == 0 else None}


@router.get("/conntrack")
def conntrack() -> dict:
    """The connection-tracking table - what makes the stateful lesson land."""
    rc, out, _ = _run(["conntrack", "-L", "-o", "extended"])
    if rc != 0:
        return {"available": False, "entries": []}
    entries = [line.strip() for line in out.splitlines() if line.strip()]
    return {"available": True, "entries": entries}


@router.get("/routes")
def routes() -> dict:
    """The live kernel routing table - the routes actually in play, BOTH families.

    Read-only, distinct from the Routing page editor (which only manages user static
    routes in routes.csv). Surfaces the default route (from the WAN interface gateway),
    the kernel connected routes (auto-created from interface IPs), and any static
    routes - each tagged with a `kind`, its `family` (ipv4/ipv6), and its logical
    interface name. Loopback routes are dropped as noise; the UI shows v4/v6 per the
    protocol focus.
    """
    dev_to_name = {i.device: i.name for i in CsvStore().load_interfaces() if i.device}

    def _prefixlen(dst: str, family: str) -> int:
        # Prefix length for sorting (most specific first). 'default' / no mask host
        # routes: default = 0, a bare host = full length (32 / 128).
        if dst in ("", "default"):
            return 0
        if "/" in dst:
            try:
                return int(dst.split("/", 1)[1])
            except ValueError:
                return 0
        return 128 if family == "ipv6" else 32

    def _collect(extra: list[str], family: str):
        rc, out, _ = _run(["ip", "-json", *extra, "route", "show"])
        if rc != 0:
            return None
        try:
            raw = json.loads(out)
        except json.JSONDecodeError:
            return None
        rows = []
        for r in raw:
            dev = r.get("dev", "")
            if dev == "lo":  # loopback routes are noise (the v4 table omits them too)
                continue
            dst = r.get("dst", "")
            gw = r.get("gateway")
            kind = "default" if dst == "default" else ("connected" if not gw else "static")
            rows.append({
                "destination": dst or "default",
                "gateway": gw or "",
                "device": dev,
                "interface": dev_to_name.get(dev, ""),
                "source": r.get("prefsrc", ""),
                "protocol": r.get("protocol", ""),
                "metric": r.get("metric", ""),
                "kind": kind,
                "family": family,
            })
        # Most specific (longest prefix) first, down to the default route; stable so
        # same-prefix routes keep the kernel's order.
        rows.sort(key=lambda e: -_prefixlen(e["destination"], family))
        return rows

    # IPv4 block first, then IPv6 (the order the UI reads top to bottom).
    v4 = _collect([], "ipv4")
    v6 = _collect(["-6"], "ipv6")
    if v4 is None and v6 is None:
        return {"available": False, "entries": []}
    return {"available": True, "entries": (v4 or []) + (v6 or [])}


@router.get("/interface-addrs")
def interface_addrs() -> dict:
    """Live global IPv6 addresses per logical interface (read-only).

    Lets the Interfaces page show the address an interface actually learned via
    SLAAC or DHCPv6, where a static address would otherwise be typed. Link-local
    (fe80::) addresses are skipped - only global-scope addresses are reported.
    """
    rc, out, _ = _run(["ip", "-json", "-6", "addr", "show"])
    if rc != 0:
        return {"available": False, "addrs": {}}
    try:
        raw = json.loads(out)
    except json.JSONDecodeError:
        return {"available": False, "addrs": {}}
    dev_to_name = {i.device: i.name for i in CsvStore().load_interfaces() if i.device}
    addrs: dict[str, list[str]] = {}
    for link in raw:
        name = dev_to_name.get(link.get("ifname", ""))
        if not name:
            continue
        for a in link.get("addr_info", []):
            if a.get("family") != "inet6" or a.get("scope") != "global" or not a.get("local"):
                continue
            addrs.setdefault(name, []).append(f"{a['local']}/{a.get('prefixlen', 64)}")
    return {"available": True, "addrs": addrs}


@router.get("/logs")
def logs(lines: int = 200) -> dict:
    """Tail kernel/journald log lines emitted by rules with log=true."""
    rc, out, _ = _run(
        ["journalctl", "-k", "-n", str(lines), "--no-pager", "-o", "short-iso", "-g", config.LOG_PREFIX]
    )
    if rc != 0:
        # Fallback: grep dmesg-style output without the journal filter.
        rc, out, _ = _run(["journalctl", "-k", "-n", str(lines), "--no-pager"])
    matched = [ln for ln in out.splitlines() if config.LOG_PREFIX in ln]
    return {"available": rc == 0, "lines": matched}


@router.get("/status")
def status() -> dict:
    engine = get_engine()
    store = CsvStore()
    s = store.load_settings()
    return {
        "version": store.version(),
        "ipv6_enabled": s.ipv6_enabled,
        "nat_enabled": s.nat_enabled,
        "ssh_enabled": s.ssh_enabled,
        "ssh_listen": s.ssh_listen_names(),
        "commit_confirm_timeout": s.commit_confirm_timeout,
        "interfaces": [i.model_dump() for i in store.load_interfaces()],
        **engine.status(),
    }
