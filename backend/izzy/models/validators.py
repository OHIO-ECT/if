"""Cross-file (referential) validation the CSV format cannot enforce on its own.

Per-row checks live on the schemas; these functions see the whole config at once:
interfaces referenced by rules must exist, IPv6 rules are rejected while the box is
in v4 mode, and the locked Default Deny must remain the last, terminal row.
"""

from __future__ import annotations

from .schemas import DhcpScope, Interface, Nptv6, PortForward, Route, Rule, Settings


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
        if r.family in ("ipv6", "both") and not settings.ipv6_enabled:
            label = "ipv4+ipv6" if r.family == "both" else "ipv6"
            raise ConfigValidationError(
                f"rule {r.id} is family={label} but IPv6 mode is off. Enable IPv6 in Settings "
                "first (ipv6_enabled=true), then add IPv6 rules."
            )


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
    for scope in dhcp or []:
        if scope.interface not in iface_names:
            raise ConfigValidationError(
                f"DHCP scope references interface {scope.interface!r}, which is not "
                "defined in interfaces.csv."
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
