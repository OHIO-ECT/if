"""Zone-based firewall lens over rules.csv (F8).

This module never renders anything. rules.csv stays the single source of truth that
compiles to nft; zones are purely an organizational VIEW that lets the same ruleset be
presented (and edited) as a classic from-zone -> to-zone policy matrix, so a class can
move between the per-interface and the zone mental models without losing config.

Mapping (the whole conversion lives here):

  * A zone is a named set of interfaces (zones.csv). Two zones are implicit and never
    stored: 'firewall' (the box itself) and 'any' (the wildcard).
  * An interface not assigned to any zone is its own "self zone" (named after the
    interface) so every interface is always placed and nothing is lost.
  * A rule's FROM-zone is the zone of its incoming interface (interface=any -> 'any').
  * A rule's TO-zone is 'firewall' when it is a to-firewall rule; else the zone whose
    on-link networks contain the rule's destination; else 'any' (blank destination, or a
    destination that does not fall inside any zone's subnet).

So rules -> zones is this bucketing, and zones -> rules is `expand_policy_to_rules`
(adding a zone policy creates one real rule per member interface). The round-trip is
lossless because rules.csv is canonical: any rule that does not fit a tidy zone pair
still exists and still shows on the Rules page; here it simply lands in its best-fit cell
with its literal source/destination preserved.
"""

from __future__ import annotations

import ipaddress

from .models import Interface, Rule, Zone

FIREWALL_ZONE = "firewall"
ANY_ZONE = "any"


def _iface_networks(iface: Interface) -> list[str]:
    """The static on-link CIDRs an interface contributes to its zone (used to map a
    rule's destination back to a zone). DHCP/SLAAC/empty addresses contribute nothing."""
    nets: list[str] = []
    for addr in ((iface.ipv4_address or "").strip(), (iface.ipv6_address or "").strip()):
        if addr.lower() in ("", "dhcp", "slaac", "pd"):
            continue
        try:
            ipaddress.ip_network(addr, strict=False)
        except ValueError:
            continue
        nets.append(addr)
    return nets


class ZoneMap:
    """Effective zone layout = explicit zones (zones.csv) plus a self-zone for every
    interface left unassigned. Everything the view/conversion needs derives from here."""

    def __init__(self, zones: list[Zone], interfaces: list[Interface]):
        self.interfaces = interfaces
        self._iface_by_name = {i.name: i for i in interfaces}
        iface_names = list(self._iface_by_name)

        # members: zone name -> [interface names], in a stable display order (explicit
        # zones in file order first, then self-zones for any unassigned interface).
        self.members: dict[str, list[str]] = {}
        self.iface_to_zone: dict[str, str] = {}
        assigned: set[str] = set()
        for z in zones:
            present = [m for m in z.members() if m in self._iface_by_name]
            self.members[z.name] = present
            for m in present:
                # First writer wins (validate_zones forbids overlap at edit time; be
                # tolerant here so a stale zones.csv can never break the view).
                self.iface_to_zone.setdefault(m, z.name)
                assigned.add(m)
        self._explicit = [z.name for z in zones]
        # Self-zones for interfaces no explicit zone claimed.
        self.unzoned = [n for n in iface_names if n not in assigned]
        for n in self.unzoned:
            self.members.setdefault(n, [n])
            self.iface_to_zone.setdefault(n, n)

        # Precompute each zone's networks.
        self.networks: dict[str, list[str]] = {}
        for zname, mem in self.members.items():
            nets: list[str] = []
            for m in mem:
                iface = self._iface_by_name.get(m)
                if iface:
                    nets.extend(_iface_networks(iface))
            self.networks[zname] = nets

    # --- ordering -----------------------------------------------------------
    def row_zones(self) -> list[str]:
        """Zones traffic can originate from: every zone with interfaces, then 'any'
        (the Default Deny / interface=any rules)."""
        return [z for z in self._explicit if self.members.get(z)] + self.unzoned + [ANY_ZONE]

    def col_zones(self) -> list[str]:
        """Zones traffic can be destined to: the source zones plus 'firewall' and 'any'."""
        return [z for z in self._explicit if self.members.get(z)] + self.unzoned + [FIREWALL_ZONE, ANY_ZONE]

    # --- rule -> (from, to) -------------------------------------------------
    def from_zone(self, rule: Rule) -> str:
        if rule.interface == "any":
            return ANY_ZONE
        return self.iface_to_zone.get(rule.interface, rule.interface)

    def to_zone(self, rule: Rule) -> str:
        if rule.direction == "to-firewall":
            return FIREWALL_ZONE
        if not rule.destination:
            return ANY_ZONE
        return self._zone_for_destination(rule.destination)

    def _zone_for_destination(self, destination: str) -> str:
        try:
            dest = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            return ANY_ZONE
        # Exact CIDR match first, then containment (destination inside a zone subnet).
        for zname, nets in self.networks.items():
            if destination in nets:
                return zname
        for zname, nets in self.networks.items():
            for n in nets:
                try:
                    net = ipaddress.ip_network(n, strict=False)
                except ValueError:
                    continue
                if net.version == dest.version and dest.subnet_of(net):
                    return zname
        return ANY_ZONE


def policy_view(rule: Rule, zmap: ZoneMap) -> dict:
    """One rule presented as a zone policy (its row in a matrix cell)."""
    return {
        "id": rule.id,
        "from_zone": zmap.from_zone(rule),
        "to_zone": zmap.to_zone(rule),
        "interface": rule.interface,
        "direction": rule.direction,
        "action": rule.action,
        "family": rule.family,
        "protocol": rule.protocol,
        "dest_port": rule.dest_port,
        "source": rule.source,
        "destination": rule.destination,
        "state": rule.state,
        "enabled": rule.enabled,
        "log": rule.log,
        "locked": rule.locked,
        "auto": rule.auto,
        "description": rule.description,
    }


def build_matrix(rules: list[Rule], zones: list[Zone], interfaces: list[Interface]) -> dict:
    """The full zone view: zone definitions, the row/column zone order, and every rule
    bucketed into its (from_zone, to_zone) cell. Pure derivation from rules.csv."""
    zmap = ZoneMap(zones, interfaces)
    policies = [policy_view(r, zmap) for r in rules]
    return {
        "zones": [
            {
                "name": z.name,
                "interfaces": zmap.members.get(z.name, []),
                "networks": zmap.networks.get(z.name, []),
                "description": z.description,
            }
            for z in zones
        ],
        "self_zones": [
            {"name": n, "interfaces": [n], "networks": zmap.networks.get(n, []), "description": ""}
            for n in zmap.unzoned
        ],
        "row_zones": zmap.row_zones(),
        "col_zones": zmap.col_zones(),
        "policies": policies,
    }


def default_zone_assignment(interfaces: list[Interface]) -> list[Zone]:
    """A sensible starting zone layout derived from the interfaces (the explicit
    rules->zones helper, used by POST /zones/sync): WAN -> 'untrust', every other
    interface -> 'trust'. Only zones that end up with members are returned."""
    wan = [i.name for i in interfaces if i.name == "WAN"]
    rest = [i.name for i in interfaces if i.name != "WAN"]
    out: list[Zone] = []
    if wan:
        out.append(Zone(name="untrust", interfaces=",".join(wan),
                        description="Untrusted uplink (the internet side)"))
    if rest:
        out.append(Zone(name="trust", interfaces=",".join(rest),
                        description="Trusted internal network(s)"))
    return out


def expand_policy_to_rules(
    *,
    from_zone: str,
    to_zone: str,
    action: str,
    family: str = "ipv4",
    protocol: str = "",
    dest_port: str = "",
    source: str = "",
    state: str = "",
    log: bool = False,
    enabled: bool = True,
    description: str = "",
    zmap: ZoneMap,
) -> list[dict]:
    """Expand one zone policy into concrete rule parameter dicts (zones -> rules), one per
    member interface of the from-zone. The to-zone fixes the direction and destination:
    'firewall' -> a to-firewall rule (no destination); 'any' -> a through rule to anywhere
    (no destination); a real zone -> a through rule whose destination is each of that
    zone's on-link networks matching the family (so the policy targets that zone's hosts).

    Returns dicts shaped like RuleCreate (no id); the caller turns them into Rule rows.
    Raises ValueError with a teaching message on an unusable request."""
    members = zmap.members.get(from_zone)
    if from_zone in (ANY_ZONE, FIREWALL_ZONE) or not members:
        raise ValueError(
            f"{from_zone!r} cannot be a policy's source zone; pick a zone that has "
            f"interfaces (traffic originates on an interface)."
        )

    to_firewall = to_zone == FIREWALL_ZONE
    dests: list[str] = []
    if not to_firewall and to_zone != ANY_ZONE:
        for n in zmap.networks.get(to_zone, []):
            ver = ipaddress.ip_network(n, strict=False).version
            if family == "ipv4" and ver == 4:
                dests.append(n)
            elif family == "ipv6" and ver == 6:
                dests.append(n)
        # A zone with no on-link subnet of this family can't be addressed; fall back to a
        # destination-less rule so the policy still applies from-zone-wide (honest: it
        # then reads as "to anywhere", which the Rules page shows verbatim).

    base = {
        "direction": "to-firewall" if to_firewall else "through",
        "family": family,
        "action": action,
        "source": source,
        "protocol": protocol,
        "dest_port": dest_port,
        "state": state,
        "log": log,
        "enabled": enabled,
        "description": description,
    }
    out: list[dict] = []
    for m in members:
        if dests:
            for d in dests:
                out.append({**base, "interface": m, "destination": d})
        else:
            out.append({**base, "interface": m, "destination": ""})
    return out
