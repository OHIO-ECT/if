"""rules.csv (+ interfaces.csv) -> a native nftables ruleset.

Two chains in `table inet izzy`:

* `forward` - traffic routed THROUGH the box ("through" rules). First-match,
  top-to-bottom, in CSV order. Policy `accept` is a failsafe so a bad compile degrades
  open; the visible Default Deny does the real blocking.
* `input` - traffic addressed TO the box ("to-firewall" rules: management / anti-lockout).
  `iif lo` (localhost) and established/related are always allowed and cannot be removed;
  everything else is governed by the visible to-firewall rules and the SAME locked
  Default Deny. So "Deny All" blocks both THROUGH and TO the box, while the localhost
  GUI on the firewall is the un-overridable way back in.

Every rule carries a `counter` (live hit count, surfaced next to its row) and a
`comment "<rule-id>"` - the stable key the counter read-back maps back to, since
nft handles are reassigned on every reload but our comment is not.
"""

from __future__ import annotations

import ipaddress

from ..config import LOG_PREFIX, NFT_FAMILY, NFT_TABLE
from ..models import Interface, NatMasq, Nptv6, PortForward, Rule, Settings

TAB = "\t"


def _is_v6_addr(s: str) -> bool:
    return ipaddress.ip_address(s).version == 6


def _is_v6_net(s: str) -> bool:
    return ipaddress.ip_network(s, strict=False).version == 6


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
    elif rule.protocol == "tcp_udp":
        # Match TCP and UDP together. l4proto restricts to the two, and `th dport`
        # (transport-header port) reads the port for either, so one rule covers both.
        tokens.append("meta l4proto { tcp, udp }")
        if rule.dest_port:
            tokens.append(_render_ports("th", rule.dest_port))
    elif rule.protocol == "icmp":
        if rule.family == "ipv6":
            tokens.append("meta l4proto ipv6-icmp")
        elif rule.family == "both":
            tokens.append("meta l4proto { icmp, ipv6-icmp }")
        else:
            tokens.append("meta l4proto icmp")

    if rule.state:
        tokens.append(f"ct state {rule.state}")

    tokens.append("counter")

    if rule.log:
        tokens.append(f'log prefix "{LOG_PREFIX}:{rule.id}:"')

    tokens.append(rule.action)
    tokens.append(f'comment "{rule.id}"')
    return " ".join(tokens)


def _pf_ports(p: PortForward) -> str:
    return p.internal_port or p.external_port


def render_nft(
    rules: list[Rule],
    interfaces: list[Interface],
    settings: Settings | None = None,
    portforwards: list[PortForward] | None = None,
    natmasq: list[NatMasq] | None = None,
    nptv6: list[Nptv6] | None = None,
) -> str:
    """Render the full ruleset. Only enabled rules are emitted, in CSV order."""
    dev_map = interface_device_map(interfaces)
    ipv6_on = settings.ipv6_enabled if settings else False
    # IPv4 is torn down in IPv6-only mode (ipv4_enabled false): v4 rules / NAT / port-forwards
    # are suppressed below so the firewall stops emitting IPv4 entirely. Defaults to True
    # (a None settings = dev/test path keeps v4).
    ipv4_on = settings.ipv4_enabled if settings else True
    # NPTv6 (stateless 1:1 IPv6 prefix translation) renders only when IPv6 is in scope.
    npts = [n for n in (nptv6 or []) if n.enabled] if ipv6_on else []

    def _npt_snat(n: Nptv6) -> str:
        dev = dev_map.get(n.interface, n.interface)
        return (f'{TAB}{TAB}oifname "{dev}" ip6 saddr {n.internal_prefix} '
                f'snat ip6 prefix to {n.external_prefix} comment "nptv6"')

    def _npt_dnat(n: Nptv6) -> str:
        dev = dev_map.get(n.interface, n.interface)
        return (f'{TAB}{TAB}iifname "{dev}" ip6 daddr {n.external_prefix} '
                f'dnat ip6 prefix to {n.internal_prefix} comment "nptv6"')

    def _npt_forward(n: Nptv6) -> str:
        # Inbound-initiated traffic, post-DNAT (daddr is now the internal prefix), must be
        # let through the F4 locked-down forward chain - same idea as a port forward.
        dev = dev_map.get(n.interface, n.interface)
        return (f'{TAB}{TAB}iifname "{dev}" ip6 daddr {n.internal_prefix} '
                f'counter accept comment "nptv6-fwd"')
    # A port-forward renders only when its family is in scope: a v6 forward needs IPv6 on,
    # a v4 forward needs IPv4 on (so IPv6-only mode drops the v4 forwards too).
    pfs = [p for p in (portforwards or []) if p.enabled
           and (ipv6_on if _is_v6_addr(p.internal_ip) else ipv4_on)]

    def _pf_dnat(p: PortForward) -> str:
        dev = dev_map.get(p.interface, p.interface)
        if _is_v6_addr(p.internal_ip):
            nfproto, saddr = "ipv6", "ip6 saddr"
            dnat = f"dnat ip6 to [{p.internal_ip}]:{_pf_ports(p)}"  # brackets delimit v6 addr + port
        else:
            nfproto, saddr = "ipv4", "ip saddr"
            dnat = f"dnat ip to {p.internal_ip}:{_pf_ports(p)}"
        src = f" {saddr} {p.source}" if p.source else ""
        return (f'{TAB}{TAB}iifname "{dev}" meta nfproto {nfproto}{src} {p.protocol} dport '
                f'{p.external_port} {dnat} comment "pf"')

    def _pf_forward(p: PortForward) -> str:
        # The post-DNAT packet (daddr=internal host, dport=internal port) must be let
        # through the forward chain - F4 locked WAN down, so without this the forward
        # would hit the Default Deny.
        dev = dev_map.get(p.interface, p.interface)
        v6 = _is_v6_addr(p.internal_ip)
        nfproto, daddr, saddr = ("ipv6", "ip6 daddr", "ip6 saddr") if v6 else ("ipv4", "ip daddr", "ip saddr")
        src = f" {saddr} {p.source}" if p.source else ""
        return (f'{TAB}{TAB}iifname "{dev}" meta nfproto {nfproto} {daddr} {p.internal_ip}{src} '
                f'{p.protocol} dport {_pf_ports(p)} counter accept comment "pf-fwd"')

    enabled = [r for r in rules if r.enabled]
    # IPv6-only mode (ipv4 off): stop emitting IPv4-family rules - they are inert once the
    # box has no v4 address, and "stop emitting IPv4" is the point. family=both/any/ipv6
    # rules still render, so the anti-lockout management (the LAN web rule ships family=both)
    # and the Default Deny survive, keeping the box manageable over IPv6.
    if not ipv4_on:
        enabled = [r for r in enabled if r.family != "ipv4"]
    # The locked Default Deny (interface=any) terminates BOTH chains; any other locked
    # rule (e.g. the LAN anti-lockout allow) is a normal direction-grouped rule.
    deny = [r for r in enabled if r.locked and r.interface == "any"]
    rest = [r for r in enabled if not (r.locked and r.interface == "any")]
    through = [r for r in rest if r.direction == "through"]
    to_fw = [r for r in rest if r.direction == "to-firewall"]

    def _emit(rule: Rule) -> str:
        desc = f"  # {rule.description}" if rule.description else ""
        return f"{TAB}{TAB}{_render_rule(rule, dev_map)}{desc}"

    lines: list[str] = []
    # Atomic replace: ensure the table exists, delete it (dropping every chain + rule),
    # then recreate it - all in one transactional `nft -f`. Without this preamble,
    # `nft -f` MERGES the table into the live one and the chains accumulate duplicate /
    # stale rules on every apply (a disabled rule's old copy keeps matching traffic).
    lines.append(f"add table {NFT_FAMILY} {NFT_TABLE}")
    lines.append(f"delete table {NFT_FAMILY} {NFT_TABLE}")
    lines.append(f"table {NFT_FAMILY} {NFT_TABLE} {{")

    # forward chain - traffic routed THROUGH the box ("through" rules), terminated by
    # the locked Default Deny. policy accept is a failsafe so a bad compile degrades open.
    lines.append(f"{TAB}chain forward {{")
    lines.append(f"{TAB}{TAB}type filter hook forward priority 0; policy accept;")
    for rule in through:
        lines.append(_emit(rule))
    for p in pfs:
        lines.append(_pf_forward(p))
    # NAT64: let IPv6 traffic destined to the translation prefix reach Jool (which hooks
    # netfilter to rewrite v6->v4). Without this the F4 locked-down forward chain would
    # drop it at the Default Deny before Jool gets to translate it.
    nat64_on = bool(settings and settings.nat64_enabled and ipv6_on)
    if nat64_on:
        lines.append(f'{TAB}{TAB}ip6 daddr {settings.nat64_prefix} counter accept comment "nat64"')
    for n in npts:
        lines.append(_npt_forward(n))
    for rule in deny:
        lines.append(_emit(rule))
    lines.append(f"{TAB}}}")
    lines.append("")

    # input chain - traffic addressed TO the box itself. `iif lo` (localhost, the
    # un-overridable anti-lockout guarantee) and established/related (the box's own
    # outbound replies) are essential and always emitted; then the visible "to-firewall"
    # rules (management / anti-lockout), terminated by the SAME locked Default Deny. So
    # the Default Deny blocks traffic both THROUGH and TO the box.
    lines.append(f"{TAB}chain input {{")
    lines.append(f"{TAB}{TAB}type filter hook input priority 0; policy accept;")
    lines.append(f'{TAB}{TAB}iif "lo" accept')
    lines.append(f"{TAB}{TAB}ct state established,related accept")
    for rule in to_fw + deny:
        lines.append(_emit(rule))
    lines.append(f"{TAB}}}")

    # prerouting chain - destination NAT (port forwards / redirection) plus the inbound
    # half of NPTv6 (rewrite the external prefix back to the internal one). Only emitted
    # when there is content; the matching forward-accepts were injected above so the
    # rewritten traffic survives the (F4) locked-down forward chain.
    if pfs or npts:
        lines.append("")
        lines.append(f"{TAB}chain prerouting {{")
        lines.append(f"{TAB}{TAB}type nat hook prerouting priority dstnat; policy accept;")
        for p in pfs:
            lines.append(_pf_dnat(p))
        for n in npts:
            lines.append(_npt_dnat(n))
        lines.append(f"{TAB}}}")

    # postrouting chain - source NAT (masquerade) for traffic leaving the WAN, so
    # inside clients reach the uplink. Per-network and per-family: a v4 network -> ip
    # saddr / nfproto ipv4 (gated by the nat_enabled master), a v6 network (NAT66) ->
    # ip6 saddr / nfproto ipv6 (gated by its own ipv6_nat_enabled master, and only when
    # IPv6 is in scope, since most v6 networks route without NAT). Rendered only when a
    # WAN device exists and there is at least one renderable network.
    nat_on = settings.nat_enabled if settings else True
    nat6_on = settings.ipv6_nat_enabled if settings else False
    wan_dev = dev_map.get("WAN")
    masq_lines: list[str] = []
    if wan_dev:
        for m in (natmasq or []):
            if not m.enabled:
                continue
            v6 = _is_v6_net(m.network)
            if v6 and not (ipv6_on and nat6_on):
                continue            # NAT66 master off, or IPv6 out of scope
            if not v6 and (not nat_on or not ipv4_on):
                continue            # IPv4 masquerade master off, or IPv4 torn down (v6-only)
            nfproto, saddr, comment = ("ipv6", "ip6 saddr", "nat6") if v6 else ("ipv4", "ip saddr", "nat")
            masq_lines.append(f'{TAB}{TAB}meta nfproto {nfproto} oifname "{wan_dev}" {saddr} '
                              f'{m.network} counter masquerade comment "{comment}"')
    # The outbound half of NPTv6 (rewrite the internal source prefix to the external one)
    # rides the same postrouting chain as masquerade.
    npt_snat_lines = [_npt_snat(n) for n in npts]
    if masq_lines or npt_snat_lines:
        lines.append("")
        lines.append(f"{TAB}chain postrouting {{")
        lines.append(f"{TAB}{TAB}type nat hook postrouting priority srcnat; policy accept;")
        lines.extend(masq_lines)
        lines.extend(npt_snat_lines)
        lines.append(f"{TAB}}}")

    lines.append("}")
    return "\n".join(lines) + "\n"
