"""Cross-file (referential) validation the CSV format cannot enforce on its own.

Per-row checks live on the schemas; these functions see the whole config at once:
interfaces referenced by rules must exist, IPv6 rules are rejected while the box is
in v4 mode, and the locked Default Deny must remain the last, terminal row.
"""

from __future__ import annotations

import ipaddress

from .schemas import DhcpScope, Interface, Nptv6, PortForward, Route, Rule, Settings, Zone


def _has_static_host(iface: Interface, want_v6: bool) -> bool:
    """True if the interface carries a static host address of the given family (the local
    address a DHCP relay forwards from)."""
    addr = ((iface.ipv6_address if want_v6 else iface.ipv4_address) or "").strip()
    if addr in ("", "dhcp", "slaac", "pd"):
        return False
    try:
        return ipaddress.ip_interface(addr).version == (6 if want_v6 else 4)
    except ValueError:
        return False


class ConfigValidationError(ValueError):
    """Raised when the assembled config is internally inconsistent.

    The message is meant to be shown to a student, so keep it explanatory.
    """


def validate_ruleset(
    rules: list[Rule], interfaces: list[Interface], settings: Settings
) -> None:
    iface_names = {i.name for i in interfaces}

    # The Default Deny is the locked interface=any rule (other rules - e.g. the LAN
    # anti-lockout allow - may also be locked, but only the any/any drop is the floor).
    denies = [r for r in rules if r.locked and r.interface == "any"]
    if len(denies) != 1:
        raise ConfigValidationError(
            f"there must be exactly one locked Default Deny (interface=any) rule, found "
            f"{len(denies)}. The Default Deny is the floor of the rule list and cannot be removed."
        )
    deny = denies[0]
    if rules[-1].id != deny.id:
        raise ConfigValidationError(
            "the Default Deny must be the very last rule - nothing may sit below it, "
            "or that traffic could never be reached."
        )
    if deny.family != "any":
        raise ConfigValidationError(
            "the Default Deny must stay interface=any and family=any so it catches "
            "every interface and both IP families."
        )
    if deny.action not in ("drop", "reject") or not deny.enabled:
        raise ConfigValidationError(
            "the Default Deny must be enabled and set to drop or reject."
        )

    for r in rules:
        if r.interface != "any" and r.interface not in iface_names:
            raise ConfigValidationError(
                f"rule {r.id} references interface {r.interface!r}, which is not defined "
                f"in interfaces.csv. Known interfaces: {sorted(iface_names) or '(none)'}."
            )
        # Student rules can't be ipv6/both while IPv6 is off. LOCKED rules are exempt: the
        # anti-lockout management rules ship family=both so management survives over IPv6
        # when IPv4 is torn down (IPv6-only mode), and 'both' renders no nfproto, so it still
        # matches v4 while IPv6 is off - inert for v6, never a lockout.
        if r.family in ("ipv6", "both") and not settings.ipv6_enabled and not r.locked:
            label = "ipv4+ipv6" if r.family == "both" else "ipv6"
            raise ConfigValidationError(
                f"rule {r.id} is family={label} but IPv6 mode is off. Enable IPv6 in Settings "
                "first (ipv6_enabled=true), then add IPv6 rules."
            )


def validate_zones(zones: list[Zone], interfaces: list[Interface]) -> None:
    """Validate the zone definitions (F8 zone-based firewall lens).

    Zones are an organizational view over rules.csv and never render to nft, so this is
    enforced only at edit time (the Zones API), NOT in the apply pipeline: a stale zone
    must never be able to block a firewall apply. Checks: unique names, every member
    interface exists, and no interface lives in two zones at once.
    """
    iface_names = {i.name for i in interfaces}
    seen_names: set[str] = set()
    iface_owner: dict[str, str] = {}
    for z in zones:
        key = z.name.lower()
        if key in seen_names:
            raise ConfigValidationError(
                f"two zones are both named {z.name!r}; zone names must be unique."
            )
        seen_names.add(key)
        for m in z.members():
            if m not in iface_names:
                raise ConfigValidationError(
                    f"zone {z.name!r} includes interface {m!r}, which is not defined in "
                    f"interfaces.csv. Known interfaces: {sorted(iface_names) or '(none)'}."
                )
            if m in iface_owner:
                raise ConfigValidationError(
                    f"interface {m!r} is in two zones ({iface_owner[m]!r} and {z.name!r}); "
                    f"each interface belongs to exactly one zone."
                )
            iface_owner[m] = z.name


def validate_config(
    *,
    rules: list[Rule],
    interfaces: list[Interface],
    settings: Settings,
    dhcp: list[DhcpScope] | None = None,
    routes: list[Route] | None = None,
    portforwards: list[PortForward] | None = None,
    nptv6: list[Nptv6] | None = None,
) -> None:
    """Validate the whole tree. Raises ConfigValidationError on the first problem."""
    validate_ruleset(rules, interfaces, settings)

    iface_names = {i.name for i in interfaces}
    iface_by_name = {i.name: i for i in interfaces}
    for scope in dhcp or []:
        if scope.interface not in iface_names:
            raise ConfigValidationError(
                f"DHCP scope references interface {scope.interface!r}, which is not "
                "defined in interfaces.csv."
            )
        # A relay forwards from the interface's own address, so the interface must carry a
        # static address of the upstream server's family (a DHCP-client interface can't relay).
        if scope.mode == "relay" and scope.relay_server:
            want_v6 = ipaddress.ip_address(scope.relay_server).version == 6
            if not _has_static_host(iface_by_name[scope.interface], want_v6):
                fam = "IPv6" if want_v6 else "IPv4"
                raise ConfigValidationError(
                    f"DHCP relay on {scope.interface!r} needs a static {fam} address on that "
                    f"interface (the relay forwards from it); set one in Interfaces."
                )
    for route in routes or []:
        if route.interface and route.interface not in iface_names:
            raise ConfigValidationError(
                f"route to {route.destination} references interface {route.interface!r}, "
                "which is not defined in interfaces.csv."
            )
    for pf in portforwards or []:
        if pf.interface not in iface_names:
            raise ConfigValidationError(
                f"port forward (port {pf.external_port}) references interface "
                f"{pf.interface!r}, which is not defined in interfaces.csv."
            )
    for n in nptv6 or []:
        if n.interface not in iface_names:
            raise ConfigValidationError(
                f"NPTv6 map ({n.internal_prefix} -> {n.external_prefix}) references interface "
                f"{n.interface!r}, which is not defined in interfaces.csv."
            )
