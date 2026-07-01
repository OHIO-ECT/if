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
from ...zones import build_matrix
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


def _text_table(headers: list[str], rows: list[list[str]]) -> str:
    """Render a fixed-width aligned text table: header, separator, then rows."""
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    def line(cells):
        return "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells)).rstrip()
    sep = "  ".join("-" * w for w in widths)
    return "\n".join([line(headers), sep, *[line(r) for r in rows]])


def _match_fields_summary(source, destination, protocol, dest_port, state) -> str:
    """Human-readable match, mirroring the Rules page's matchSummary()."""
    parts = []
    if source:
        parts.append(f"from {source}")
    if destination:
        parts.append(f"to {destination}")
    if protocol:
        proto = "tcp/udp" if protocol == "tcp_udp" else protocol
        parts.append(proto + (f":{dest_port}" if dest_port else ""))
    if state:
        parts.append(f"state {state}")
    return " ".join(parts) if parts else "any"


def _rule_match_summary(r) -> str:
    return _match_fields_summary(r.source, r.destination, r.protocol, r.dest_port, r.state)


def _rule_is_managed(r) -> bool:
    # System-managed rules the UI hides by default: auto (DHCP / SLAAC / DHCPv6 client +
    # server services) and unlocked established/related return-traffic rules.
    return r.auto or (not r.locked and "established" in (r.state or ""))


def _report_firewall() -> str:
    # Concept-first (not nft syntax): the firewall as interfaces x directions x rules.
    # A firewall is a router that can say no - each interface reads its inbound rules top
    # to bottom, first match wins, and anything unmatched falls through to Default Deny.
    store = CsvStore()
    s = store.load_settings()
    ipv4_on, ipv6_on = s.ipv4_enabled, s.ipv6_enabled

    def in_scope(fam: str) -> bool:
        if fam == "ipv4":
            return ipv4_on
        if fam == "ipv6":
            return ipv6_on
        return True  # both / any render in whatever families are enabled

    all_rules = store.load_rules()
    order = [i.name for i in store.load_interfaces() if i.enabled]
    rank = {name: idx for idx, name in enumerate(order)}
    action_label = {"accept": "Allow", "drop": "Drop", "reject": "Reject"}

    def grouped(subset):
        # Group by interface (enabled order), Default Deny (interface 'any') last, keeping
        # each interface's rules in their evaluation (CSV) order.
        return [r for _, r in sorted(enumerate(subset),
                key=lambda t: (rank.get(t[1].interface, len(order)), t[0]))]

    in_scope_rules = [r for r in all_rules if in_scope(r.family)]
    main = grouped([r for r in in_scope_rules if not _rule_is_managed(r)])
    managed = grouped([r for r in in_scope_rules if _rule_is_managed(r)])

    headers = ["#", "Interface", "Direction", "Action"]
    if ipv6_on:
        headers.append("Family")
    headers += ["Match", "Enabled", "Description"]

    def rows_for(subset):
        out = []
        for n, r in enumerate(subset, 1):
            direction = "to firewall" if r.direction == "to-firewall" else "through"
            row = [str(n), r.interface, direction, action_label.get(r.action, r.action)]
            if ipv6_on:
                row.append("ipv4+ipv6" if r.family == "both" else r.family)
            desc = r.description or ("Default Deny" if (r.locked and r.interface == "any") else "")
            row += [_rule_match_summary(r), "on" if r.enabled else "off", desc]
            out.append(row)
        return out

    title = ("Firewall policy - inbound, first match wins (top to bottom per interface); "
             "anything not matched falls through to the Default Deny.")
    blocks = [f"{title}\n\n{_text_table(headers, rows_for(main))}"]
    if managed:
        blocks.append(
            "System-managed rules (the firewall adds these for you: DHCP / SLAAC / DHCPv6 "
            "clients and server services, plus established/related return traffic):\n"
            + _text_table(headers, rows_for(managed)))
    rules_block = "\n\n".join(blocks)
    # In Zone mode, lead with the zone view (the same firewall grouped into zones); the
    # per-interface rule table follows below it.
    if s.zones_enabled:
        zones_block = _firewall_zones_section(store, all_rules, in_scope, action_label)
        return f"{zones_block}\n\n\n{rules_block}"
    return rules_block


def _firewall_zones_section(store, all_rules, in_scope, action_label) -> str:
    """Zone-mode addendum for the Firewall report: a Zone table (interfaces per zone) and
    the from-zone -> to-zone policy table, derived from the same rules (build_matrix)."""
    matrix = build_matrix(all_rules, store.load_zones(), store.load_interfaces())

    # Zone definitions: explicit zones plus the self-zones for any unzoned interface.
    zrows = [[z["name"], ", ".join(z["interfaces"]) or "(none)",
              ", ".join(z["networks"]), z["description"]]
             for z in matrix["zones"] + matrix["self_zones"]]
    ztable = _text_table(["Zone", "Interfaces", "Networks", "Description"], zrows) if zrows else "(no zones defined)"

    # Policies (each is one rule mapped to a from->to cell), non-managed + in scope, in
    # matrix order (row zones x column zones).
    rowrank = {z: i for i, z in enumerate(matrix["row_zones"])}
    colrank = {z: i for i, z in enumerate(matrix["col_zones"])}
    def managed(p):
        return p["auto"] or (not p["locked"] and "established" in (p["state"] or ""))
    pols = [p for p in matrix["policies"] if not managed(p) and in_scope(p["family"])]
    pols.sort(key=lambda p: (rowrank.get(p["from_zone"], 99), colrank.get(p["to_zone"], 99)))
    prows = [[p["from_zone"], p["to_zone"], action_label.get(p["action"], p["action"]),
              _match_fields_summary(p["source"], p["destination"], p["protocol"], p["dest_port"], p["state"]),
              "on" if p["enabled"] else "off", p["description"]] for p in pols]
    ptable = _text_table(["From zone", "To zone", "Action", "Match", "Enabled", "Description"], prows) \
        if prows else "(no zone policies)"

    return "\n\n".join([
        "Zone view - the same firewall grouped into zones (a lossless lens over the rules below).",
        "Zones (a zone is a named group of interfaces):\n" + ztable,
        "Reserved zones: 'firewall' = the box itself (to-firewall rules); 'any' = the Default Deny wildcard.",
        "Zone policies (read as: traffic from-zone -> to-zone):\n" + ptable,
    ])


def _report_nat() -> str:
    # Concept-first (not nft syntax): what NAT does at the WAN boundary, in three parts -
    # source NAT (masquerade), destination NAT (port forwarding), and IPv6 NPTv6. Read
    # from the same config the NAT page edits, so the report and the page always agree.
    store = CsvStore()
    s = store.load_settings()
    ipv4_on, ipv6_on = s.ipv4_enabled, s.ipv6_enabled

    def in_scope(v: str) -> bool:
        # An address/CIDR is in scope when its family's protocol is enabled (blank = both).
        if not v:
            return True
        return ipv6_on if ":" in v else ipv4_on

    parts = ["NAT - rewriting addresses at the WAN boundary."]

    # Source NAT (masquerade): inside networks share the WAN address outbound.
    masq = [m for m in store.load_natmasq() if in_scope(m.network)]
    lead = "Source NAT (masquerade): inside networks share the WAN address on the way out."
    if not s.nat_enabled:
        lead += "  [NAT is OFF in Settings - these are not applied.]"
    if masq:
        rows = [[m.network, "on" if m.enabled else "off", m.description] for m in masq]
        tbl = _text_table(["Source network", "Enabled", "Description"], rows)
    else:
        tbl = "(none configured)"
    parts.append(f"{lead}\n{tbl}")

    # Destination NAT (port forwarding): expose an inside service to the outside.
    pf = [p for p in store.load_portforwards() if in_scope(p.internal_ip)]
    lead = "Port forwarding (destination NAT): expose an inside service to the outside."
    if pf:
        rows = []
        for p in pf:
            dest = f"{p.internal_ip}:{p.internal_port or p.external_port}"
            rows.append([p.interface, p.protocol, p.external_port, dest,
                         p.source or "any", "on" if p.enabled else "off", p.description])
        tbl = _text_table(["Interface", "Proto", "Ext port", "-> Internal host:port",
                           "Source", "Enabled", "Description"], rows)
    else:
        tbl = "(none configured)"
    parts.append(f"{lead}\n{tbl}")

    # NPTv6 (stateless 1:1 IPv6 prefix translation) - IPv6 only, so shown only when on.
    if ipv6_on:
        npt = store.load_nptv6()
        lead = "NPTv6 (stateless 1:1 IPv6 prefix translation)."
        if npt:
            rows = [[n.interface, n.internal_prefix, n.external_prefix,
                     "on" if n.enabled else "off", n.description] for n in npt]
            tbl = _text_table(["Interface", "Internal prefix", "External prefix",
                               "Enabled", "Description"], rows)
        else:
            tbl = "(none configured)"
        parts.append(f"{lead}\n{tbl}")

    return "\n\n".join(parts)


def _dns_in_scope(d, ipv4_on: bool, ipv6_on: bool) -> bool:
    # Mirrors the DNS page's dnsInScope: A / v4 upstream need IPv4; AAAA / client6 / v6
    # upstream need IPv6; CNAME/MX/TXT/PTR are neutral. Order matches the frontend.
    if d.type == "client6" or d.record == "AAAA":
        return ipv6_on
    if d.record == "A":
        return ipv4_on
    if d.type == "upstream":
        return ipv6_on if ":" in (d.address or "") else ipv4_on
    return True


def _report_dhcpdns() -> str:
    # Concept-first (not dnsmasq.conf syntax): DHCP hands out addresses per interface; DNS
    # resolves names. Tables come from the DHCP/DNS config the pages edit, then the live
    # leases are appended as evidence of who actually got an address.
    store = CsvStore()
    s = store.load_settings()
    ipv4_on, ipv6_on = s.ipv4_enabled, s.ipv6_enabled
    scopes = store.load_dhcp()
    parts = ["DHCP - the firewall hands out addresses to clients on each interface."]

    if ipv4_on:
        rows = []
        for sc in scopes:
            if sc.mode == "relay":
                pool, gw, dns = f"relay -> {sc.relay_server}", "", ""
            else:
                pool = f"{sc.range_start} - {sc.range_end}" if sc.range_start else "(no pool)"
                gw, dns = sc.gateway, sc.dns
            rows.append([sc.interface, sc.mode, pool, sc.lease_time, gw, dns,
                         "on" if sc.enabled else "off", sc.description])
        parts.append(_text_table(
            ["Interface", "Mode", "Pool", "Lease", "Gateway", "DNS", "Enabled", "Description"], rows)
            if rows else "(no DHCP scopes configured)")

    if ipv6_on:
        v6rows = [[sc.interface, f"{sc.ipv6_range_start} - {sc.ipv6_range_end}", sc.ipv6_dns,
                   "on" if sc.enabled else "off", sc.description]
                  for sc in scopes if sc.ipv6_range_start]
        if v6rows:
            parts.append("DHCPv6 pools:\n" + _text_table(
                ["Interface", "IPv6 pool", "IPv6 DNS", "Enabled", "Description"], v6rows))

    # ---- DNS ----
    dns = [d for d in store.load_dns() if _dns_in_scope(d, ipv4_on, ipv6_on)]
    parts.append("DNS - the firewall resolves names for clients.")
    ups = [d for d in dns if d.type == "upstream"]
    hosts = [d for d in dns if d.type == "host"]
    client6 = [d for d in dns if d.type == "client6"]
    if ups:
        parts.append("Upstream resolvers (queries are forwarded here):\n" + _text_table(
            ["Resolver", "Enabled", "Description"],
            [[d.address, "on" if d.enabled else "off", d.description] for d in ups]))
    if hosts:
        parts.append("Static records (local name -> address):\n" + _text_table(
            ["Type", "Name", "Address", "Enabled", "Description"],
            [[d.record, d.name, d.address, "on" if d.enabled else "off", d.description] for d in hosts]))
    if client6:
        parts.append("IPv6 client DNS (advertised to clients):\n" + _text_table(
            ["DNS server", "Enabled", "Description"],
            [[d.address, "on" if d.enabled else "off", d.description] for d in client6]))
    if not (ups or hosts or client6):
        parts.append("(no DNS entries configured)")

    # ---- live leases (evidence of who actually got an address) ----
    leases = ""
    for p in _LEASE_PATHS:
        leases = _read_file(p)
        if leases:
            break
    parts.append("Active DHCP leases (live):\n" + (leases or "(no active leases)"))

    return "\n\n".join(parts)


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
