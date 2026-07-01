"""Observability: live counters, compiled ruleset, conntrack table, log tail.

This is the core teaching loop made visible: a CSV row -> a compiled nft statement
-> a live hit counter, all surfaced together. Each endpoint degrades gracefully
(returns empty/None) when the underlying tool is unavailable, e.g. in dev mode.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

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


def _route_prefixlen(dst: str, family: str) -> int:
    # Prefix length for sorting (most specific first). 'default' / no-mask host routes:
    # default = 0, a bare host = full length (32 / 128).
    if dst in ("", "default"):
        return 0
    if "/" in dst:
        try:
            return int(dst.split("/", 1)[1])
        except ValueError:
            return 0
    return 128 if family == "ipv6" else 32


def _collect_routes(extra: list[str], family: str, dev_to_name: dict[str, str]) -> list[dict] | None:
    """Live kernel routes for one family, tagged and sorted most-specific first.

    Returns None when `ip` is unavailable / unparseable (distinct from an empty table).
    Shared by the `/routes` endpoint and the Reports routes section.
    """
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
    rows.sort(key=lambda e: -_route_prefixlen(e["destination"], family))
    return rows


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
    # IPv4 block first, then IPv6 (the order the UI reads top to bottom).
    v4 = _collect_routes([], "ipv4", dev_to_name)
    v6 = _collect_routes(["-6"], "ipv6", dev_to_name)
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


# ---- Reports: copy-paste lab-report text blocks from live system state ----
#
# Each report section is a ready-to-paste transcript of the real read-only command(s)
# that document one area (interfaces, routes, firewall, ...). The command line is shown
# above its output so a student learns what produced the evidence. Every section degrades
# gracefully (a short parenthetical note) when a tool or file is unavailable, e.g. in dev
# mode. The frontend Reports page renders one tab per section plus an "All" tab.

# (key, label) in tab order; label is what the UI shows on the tab and the All separators.
REPORT_SECTIONS = [
    ("interfaces", "Interfaces"),
    ("routes", "Routes"),
    ("firewall", "Firewall"),
    ("nat", "NAT"),
    ("dhcpdns", "DHCP & DNS"),
    ("status", "Status"),
    ("conntrack", "Conntrack"),
    ("logs", "Logs"),
]

# dnsmasq's active-lease file varies by distro; try the common locations read-only.
_LEASE_PATHS = ("/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases")


def _cmd_block(cmd: list[str]) -> str:
    """Run a read-only command and format it as a shell transcript: the command line,
    then its output (or a short note when the tool is unavailable or the output is empty).
    """
    rc, out, err = _run(cmd)
    shown = out.rstrip("\n")
    if rc != 0 and not shown.strip():
        shown = f"({(err or 'command failed').strip()})"
    elif not shown.strip():
        shown = "(no output)"
    return f"$ {' '.join(cmd)}\n{shown}"


def _read_file(path) -> str:
    try:
        return Path(path).read_text().rstrip("\n")
    except OSError:
        return ""


def _is_lo_block(block: str) -> bool:
    """True if an `nmcli device show` block describes the loopback device."""
    for line in block.splitlines():
        if line.startswith("GENERAL.DEVICE:") and line.split(":", 1)[1].strip() == "lo":
            return True
        if line.startswith("GENERAL.TYPE:") and line.split(":", 1)[1].strip() == "loopback":
            return True
    return False


def _nmcli_status_no_lo() -> str:
    rc, out, err = _run(["nmcli", "device", "status"])
    if rc != 0 or not out.strip():
        return f"$ nmcli device status\n({(err or 'nmcli unavailable').strip()})"
    # Keep the header; drop the loopback row (device `lo` / type `loopback`).
    rows = [ln for ln in out.splitlines()
            if ln.split()[:1] != ["lo"] and ln.split()[1:2] != ["loopback"]]
    return "$ nmcli device status\n" + "\n".join(rows)


def _nmcli_show_no_lo() -> str:
    rc, out, err = _run(["nmcli", "device", "show"])
    if rc != 0 or not out.strip():
        return f"$ nmcli device show\n({(err or 'nmcli unavailable').strip()})"
    # Per-device blocks are separated by a blank line; drop the loopback block.
    blocks = [b for b in out.split("\n\n") if b.strip() and not _is_lo_block(b)]
    return "$ nmcli device show\n" + "\n\n".join(blocks)


def _report_interfaces() -> str:
    # NetworkManager is this box's network manager, so nmcli is the source of truth for
    # interface state and addressing: `device status` maps each device to its logical
    # izzy-* connection, and `device show` gives the IP4/IP6 address, gateway, and routes.
    # The loopback device is dropped from both views (a report documents the WAN/LAN/OPT
    # interfaces, not lo).
    return "\n\n".join([_nmcli_status_no_lo(), _nmcli_show_no_lo()])


def _routes_text(rows: list[dict] | None, label: str) -> str:
    """Format collected routes as an aligned text table, most-specific first."""
    header = f"$ {label}  (sorted most-specific first)"
    if rows is None:
        return f"{header}\n(ip unavailable)"
    if not rows:
        return f"{header}\n(no routes)"
    width = max(len(r["destination"]) for r in rows)
    lines = [header]
    for r in rows:
        parts = [r["destination"].ljust(width)]
        if r["gateway"]:
            parts.append(f"via {r['gateway']}")
        if r["device"]:
            parts.append(f"dev {r['device']}" + (f" ({r['interface']})" if r["interface"] else ""))
        if r["source"]:
            parts.append(f"src {r['source']}")
        if r["protocol"]:
            parts.append(f"proto {r['protocol']}")
        if r["metric"] not in ("", None):
            parts.append(f"metric {r['metric']}")
        lines.append("   ".join(parts))
    return "\n".join(lines)


def _report_routes() -> str:
    # Reuse the /routes collector so the report is sorted most-specific -> least-specific,
    # consistent with the Routing page's live table. IPv6 table only when IPv6 is enabled.
    store = CsvStore()
    dev_to_name = {i.device: i.name for i in store.load_interfaces() if i.device}
    parts = [_routes_text(_collect_routes([], "ipv4", dev_to_name), "ip route show")]
    if store.load_settings().ipv6_enabled:
        parts.append(_routes_text(_collect_routes(["-6"], "ipv6", dev_to_name), "ip -6 route show"))
    return "\n\n".join(parts)


def _report_firewall() -> str:
    return _cmd_block(["nft", "list", "ruleset"])


def _report_nat() -> str:
    # The NAT rules live in the prerouting (DNAT / port forwards) and postrouting
    # (masquerade / NAT66 / NPTv6) chains of `table inet izzy`. Either chain may not
    # exist when NAT is off; _cmd_block surfaces that as a note rather than failing.
    return "\n\n".join([
        _cmd_block(["nft", "list", "chain", "inet", config.NFT_TABLE, "prerouting"]),
        _cmd_block(["nft", "list", "chain", "inet", config.NFT_TABLE, "postrouting"]),
    ])


def _report_dhcpdns() -> str:
    conf = _read_file(config.DNSMASQ_CONF_FILE) or "(not found)"
    leases = ""
    for p in _LEASE_PATHS:
        leases = _read_file(p)
        if leases:
            break
    return "\n\n".join([
        f"# dnsmasq config ({config.DNSMASQ_CONF_FILE})\n{conf}",
        f"# active DHCP leases\n{leases or '(no active leases)'}",
    ])


def _report_status() -> str:
    st = status()
    listen = ", ".join(st["ssh_listen"]) or "(all interfaces)"
    summary = "\n".join([
        "# Izzy Firewall status",
        f"version:      {st['version']}",
        f"ipv6_enabled: {st['ipv6_enabled']}",
        f"nat_enabled:  {st['nat_enabled']}",
        f"ssh_enabled:  {st['ssh_enabled']}",
        f"ssh_listen:   {listen}",
        f"git head:     {st.get('head') or '(n/a)'}",
        f"apply_live:   {st.get('apply_live')}",
    ])
    return "\n\n".join([
        summary,
        _cmd_block(["hostname"]),
        _cmd_block(["uname", "-a"]),
        _cmd_block(["uptime"]),
    ])


def _report_conntrack() -> str:
    return _cmd_block(["conntrack", "-L"])


def _report_logs() -> str:
    lines = logs().get("lines", [])
    body = "\n".join(lines) if lines else "(no IZZY log lines yet - enable Log on a rule and generate traffic)"
    return f"# firewall log lines (journalctl -k, filtered for {config.LOG_PREFIX})\n{body}"


_REPORT_BUILDERS = {
    "interfaces": _report_interfaces,
    "routes": _report_routes,
    "firewall": _report_firewall,
    "nat": _report_nat,
    "dhcpdns": _report_dhcpdns,
    "status": _report_status,
    "conntrack": _report_conntrack,
    "logs": _report_logs,
}


@router.get("/report")
def report() -> dict:
    """Live-state text blocks for a student to copy/paste into a lab report.

    Returns `{"sections": [{"key", "label", "text"}, ...]}` in tab order. Each `text`
    is a shell-style transcript of the real command(s) for that area, captured now.
    One section failing degrades to a note rather than 500-ing the whole report.
    """
    sections = []
    for key, label in REPORT_SECTIONS:
        try:
            text = _REPORT_BUILDERS[key]()
        except Exception as e:  # never let one area take down the whole report
            text = f"(could not gather {label}: {e})"
        sections.append({"key": key, "label": label, "text": text})
    return {"sections": sections}
