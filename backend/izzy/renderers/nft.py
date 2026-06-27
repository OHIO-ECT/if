"""rules.csv (+ interfaces.csv) -> a native nftables ruleset.

Two chains in `table inet izzy`:

* `forward` - the only chain student rules touch. First-match, top-to-bottom, in
  exact CSV row order. Policy `accept` is a failsafe so a bad compile degrades open;
  the visible Default Deny does the real blocking.
* `input` - the always-on management allow (NOT from rules.csv). Management is
  permitted on every IF interface, so a student structurally cannot firewall off
  the UI no matter what forward rule they write.

Every rule carries a `counter` (live hit count, surfaced next to its row) and a
`comment "<rule-id>"` - the stable key the counter read-back maps back to, since
nft handles are reassigned on every reload but our comment is not.
"""

from __future__ import annotations

from ..config import LOG_PREFIX, NFT_FAMILY, NFT_TABLE
from ..models import Interface, Rule, Settings

TAB = "\t"


def interface_device_map(interfaces: list[Interface]) -> dict[str, str]:
    """Logical name -> kernel device. The only place a name becomes a device."""
    return {i.name: i.device for i in interfaces}


def _render_ports(proto: str, spec: str) -> str:
    spec = spec.strip()
    if "," in spec:
        inner = ", ".join(p.strip() for p in spec.split(","))
        return f"{proto} dport {{ {inner} }}"
    return f"{proto} dport {spec}"


def _render_rule(rule: Rule, dev_map: dict[str, str]) -> str:
    """One enabled rule -> one nft statement line (without indentation)."""
    tokens: list[str] = []

    if rule.interface != "any":
        device = dev_map.get(rule.interface, rule.interface)
        tokens.append(f'iifname "{device}"')

    if rule.family == "ipv4":
        tokens.append("meta nfproto ipv4")
    elif rule.family == "ipv6":
        tokens.append("meta nfproto ipv6")

    ip = "ip6" if rule.family == "ipv6" else "ip"
    if rule.source:
        tokens.append(f"{ip} saddr {rule.source}")
    if rule.destination:
        tokens.append(f"{ip} daddr {rule.destination}")

    if rule.protocol in ("tcp", "udp"):
        if rule.dest_port:
            tokens.append(_render_ports(rule.protocol, rule.dest_port))
        else:
            tokens.append(f"meta l4proto {rule.protocol}")
    elif rule.protocol == "icmp":
        tokens.append("meta l4proto ipv6-icmp" if rule.family == "ipv6" else "meta l4proto icmp")

    if rule.state:
        tokens.append(f"ct state {rule.state}")

    tokens.append("counter")

    if rule.log:
        tokens.append(f'log prefix "{LOG_PREFIX}:{rule.id}:"')

    tokens.append(rule.action)
    tokens.append(f'comment "{rule.id}"')
    return " ".join(tokens)


def render_nft(
    rules: list[Rule],
    interfaces: list[Interface],
    settings: Settings | None = None,
) -> str:
    """Render the full ruleset. Only enabled rules are emitted, in CSV order."""
    dev_map = interface_device_map(interfaces)
    mgmt_devices = [i.device for i in interfaces if i.enabled]

    lines: list[str] = []
    # Atomic replace: ensure the table exists, delete it (dropping every chain + rule),
    # then recreate it - all in one transactional `nft -f`. Without this preamble,
    # `nft -f` MERGES the table into the live one and the chains accumulate duplicate /
    # stale rules on every apply (a disabled rule's old copy keeps matching traffic).
    lines.append(f"add table {NFT_FAMILY} {NFT_TABLE}")
    lines.append(f"delete table {NFT_FAMILY} {NFT_TABLE}")
    lines.append(f"table {NFT_FAMILY} {NFT_TABLE} {{")

    # forward chain - student rules
    lines.append(f"{TAB}chain forward {{")
    lines.append(f"{TAB}{TAB}type filter hook forward priority 0; policy accept;")
    for rule in rules:
        if not rule.enabled:
            continue
        desc = f"  # {rule.description}" if rule.description else ""
        lines.append(f"{TAB}{TAB}{_render_rule(rule, dev_map)}{desc}")
    lines.append(f"{TAB}}}")
    lines.append("")

    # input chain - rendered management allow (anti-lockout), not from rules.csv
    lines.append(f"{TAB}chain input {{")
    lines.append(f"{TAB}{TAB}type filter hook input priority 0; policy accept;")
    lines.append(f'{TAB}{TAB}iif "lo" accept')
    lines.append(f"{TAB}{TAB}ct state established,related accept")
    for device in mgmt_devices:
        lines.append(f'{TAB}{TAB}iifname "{device}" accept comment "mgmt"')
    lines.append(f"{TAB}}}")

    # postrouting chain - source NAT (masquerade) for traffic leaving the WAN, so
    # LAN/OPT clients can reach the uplink. Rendered only when NAT is enabled and a
    # WAN device exists; scoped to IPv4 (this teaching firewall is IPv4-focused).
    nat_on = settings.nat_enabled if settings else True
    wan_dev = dev_map.get("WAN")
    if nat_on and wan_dev:
        lines.append("")
        lines.append(f"{TAB}chain postrouting {{")
        lines.append(f"{TAB}{TAB}type nat hook postrouting priority srcnat; policy accept;")
        lines.append(f'{TAB}{TAB}meta nfproto ipv4 oifname "{wan_dev}" counter masquerade comment "nat"')
        lines.append(f"{TAB}}}")

    lines.append("}")
    return "\n".join(lines) + "\n"
