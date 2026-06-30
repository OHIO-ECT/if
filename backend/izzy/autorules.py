"""Auto-generated firewall rules derived from interface / protocol configuration.

When an interface is a DHCP client (IPv4) or an IPv6 SLAAC / DHCPv6 client, the
firewall must accept the matching client traffic on its own input chain or those
clients never get an address. Rather than make a student hand-build those rules,
the system maintains them: each is a real rule in rules.csv flagged `auto=True`,
shown in the "Auto-generated rules" group on the Rules page (disable-able, not
deletable). `sync_auto_rules` reconciles the set whenever interfaces or the
protocol mode change: it adopts a matching rule by signature (so the pre-existing
DHCP-client rule migrates in), preserves a rule's enabled state and id, adds what
is newly needed, and drops auto rules whose interface left the relevant mode.
"""

from __future__ import annotations

import ipaddress

from .models import Rule


def _relay_family(scope) -> int | None:
    """4 or 6 for a relay scope's upstream-server family, else None."""
    if not scope.relay_server:
        return None
    try:
        return ipaddress.ip_address(scope.relay_server).version
    except ValueError:
        return None

# Fields that identify an auto rule's purpose (its "signature").
_KEY = ("interface", "direction", "family", "protocol", "dest_port")


def _key(obj):
    if isinstance(obj, dict):
        return tuple(obj.get(f, "") for f in _KEY)
    return tuple(getattr(obj, f) for f in _KEY)


def _spec(interface, family, protocol, dest_port, description) -> dict:
    return {"interface": interface, "direction": "to-firewall", "family": family,
            "action": "accept", "protocol": protocol, "dest_port": dest_port,
            "description": description}


def desired_auto_rules(interfaces, settings, dhcp) -> list[dict]:
    """The auto rules the current config calls for, both the client side (the box is a
    DHCP / SLAAC / DHCPv6 client on an interface) and the server side (the box serves
    DHCP / DNS / DHCPv6 / RA on an interface). IPv6 rules only when IPv6 is in scope
    (so they never trip the family=ipv6 validation gate when IPv6 is off)."""
    ipv6_on = settings.ipv6_enabled
    scopes_by_iface: dict = {}
    for s in dhcp:
        if s.enabled:
            scopes_by_iface.setdefault(s.interface, []).append(s)
    # sshd: which interfaces it listens on (empty ssh_listen = all interfaces).
    ssh_listen = settings.ssh_listen_names()

    # Prefix delegation is in play when the PD master is on AND some enabled link is a
    # 'pd' downstream; the uplink then runs a DHCPv6 client (IA_PD) even when it
    # addresses itself via SLAAC.
    pd_on = ipv6_on and settings.ipv6_pd_enabled
    pd_downstream = pd_on and any(
        (x.ipv6_address or "").strip().lower() == "pd" and x.enabled for x in interfaces)

    specs: list[dict] = []
    for i in interfaces:
        if not i.enabled:
            continue
        name = i.name
        # --- client side: the box gets its OWN address on this interface ---
        if (i.ipv4_address or "").strip().lower() == "dhcp":
            specs.append(_spec(name, "ipv4", "udp", "68", "DHCP client"))
        v6 = (i.ipv6_address or "").strip().lower()
        if ipv6_on and v6 in ("slaac", "dhcp"):
            # ICMPv6 carries Router Advertisements + Neighbor Discovery (both SLAAC and
            # DHCPv6 need it; DHCPv6 is triggered by the RA managed flag).
            specs.append(_spec(name, "ipv6", "icmp", "", "IPv6 SLAAC / Neighbor Discovery"))
        # DHCPv6 client (udp/546): a stateful 'dhcp' uplink, or a slaac uplink that is
        # also requesting a delegated prefix (IA_PD rides DHCPv6 even under SLAAC).
        if ipv6_on and (v6 == "dhcp" or (v6 == "slaac" and pd_downstream)):
            specs.append(_spec(name, "ipv6", "udp", "546", "DHCPv6 client"))

        # --- server side: the box SERVES (or relays for) this interface ---
        scopes = scopes_by_iface.get(name, [])
        # A relay listens for client DHCP just like a server: a v4 relay on udp/67, a v6
        # relay on udp/547. Family follows the relay_server address.
        relay_v4 = any(s.mode == "relay" and _relay_family(s) == 4 for s in scopes)
        relay_v6 = any(s.mode == "relay" and _relay_family(s) == 6 for s in scopes)
        # A 'pd' downstream is a server side too: NM (method=shared) hands out the
        # delegated /64 via RA and answers DHCPv6 on the link.
        serves_ra = ipv6_on and (i.ipv6_ra or (pd_on and v6 == "pd"))
        if any(s.range_start for s in scopes) or relay_v4:
            specs.append(_spec(name, "ipv4", "udp", "67", "DHCP relay" if relay_v4 else "DHCP server"))
        if ipv6_on and (any(s.ipv6_range_start for s in scopes) or relay_v6 or (pd_on and v6 == "pd")):
            specs.append(_spec(name, "ipv6", "udp", "547", "DHCPv6 relay" if relay_v6 else "DHCPv6 server"))
        if serves_ra:
            # Send RAs / answer Router Solicitations + ND (same signature as the client
            # ICMPv6 rule, so it dedupes if the link is both).
            specs.append(_spec(name, "ipv6", "icmp", "", "IPv6 SLAAC / Neighbor Discovery"))
        # dnsmasq serves DNS on every link it binds (a DHCP scope or RA), so accept DNS
        # there. tcp_udp covers both transports; family follows the protocol scope.
        if scopes or serves_ra:
            specs.append(_spec(name, "both" if ipv6_on else "ipv4", "tcp_udp", "53", "DNS server"))
        # SSH server: accept tcp/22 on each interface sshd listens on (empty ssh_listen
        # = all interfaces).
        if settings.ssh_enabled and (not ssh_listen or name in ssh_listen):
            specs.append(_spec(name, "both" if ipv6_on else "ipv4", "tcp", "22", "SSH server"))
    return specs


def sync_auto_rules(store) -> bool:
    """Reconcile auto rules in rules.csv with the current interfaces/settings. Returns
    True if anything changed (and saves)."""
    rules = store.load_rules()
    desired = {_key(s): s for s in desired_auto_rules(
        store.load_interfaces(), store.load_settings(), store.load_dhcp())}

    out: list[Rule] = []
    seen: set = set()
    changed = False
    for r in rules:
        k = _key(r)
        if k in desired and not r.locked:
            # This rule is (or becomes) the auto rule for its signature. Keep its id and
            # enabled state; flag it auto and refresh the description.
            seen.add(k)
            spec = desired[k]
            if not r.auto or r.description != spec["description"]:
                r = r.model_copy(update={"auto": True, "description": spec["description"]})
                changed = True
            out.append(r)
        elif r.auto and k not in desired:
            changed = True  # auto rule whose interface left the relevant mode -> drop it
        else:
            out.append(r)

    # Add newly-needed auto rules just above the locked Default Deny.
    deny_idx = next((n for n, r in enumerate(out) if r.locked and r.interface == "any"), len(out))
    for k, spec in desired.items():
        if k not in seen:
            out.insert(deny_idx, Rule(id=store.next_rule_id(), auto=True, enabled=True, **spec))
            deny_idx += 1
            changed = True

    if changed:
        store.save_rules(out)
    return changed
