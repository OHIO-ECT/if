"""Row schemas for every CSV file in the config tree.

Each model maps one CSV row. ``CSV_COLUMNS`` fixes the column order so the store
writes byte-stable output (clean git diffs). Intra-row validation lives here;
cross-file referential checks live in ``validators.py``.

Teaching-quality error messages are a feature, not a nicety: the student reads the
error and learns what the firewall expects.
"""

from __future__ import annotations

import ipaddress
from typing import ClassVar, Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

PROTOCOLS = {"", "tcp", "udp", "tcp_udp", "icmp"}
STATES = {"", "new", "established,related"}


def _addr_version(value: str, column: str) -> int:
    """Return 4 or 6 for an IP or CIDR; raise a teaching error if malformed."""
    try:
        if "/" in value:
            return ipaddress.ip_network(value, strict=False).version
        return ipaddress.ip_address(value).version
    except ValueError:
        raise ValueError(
            f"the {column!r} field is not a valid IP address or CIDR (got {value!r}). "
            f"Use something like 10.0.0.5 or 10.0.0.0/24, or leave it blank for 'any'."
        )


def _validate_port_spec(value: str) -> None:
    """Validate a port / range / comma-list like '80', '8000-8100', '53,80,443'."""
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            lo, _, hi = part.partition("-")
            bounds = (lo, hi)
        else:
            bounds = (part,)
        for p in bounds:
            if not p.isdigit() or not (1 <= int(p) <= 65535):
                raise ValueError(
                    f"the 'dest_port' field has an invalid port {p!r} in {value!r}. "
                    f"Ports must be 1-65535; use '80', '8000-8100', or '53,80,443'."
                )


class CsvModel(BaseModel):
    """Base for row models: fixed column order + CSV serialisation."""

    model_config = ConfigDict(extra="forbid")
    CSV_COLUMNS: ClassVar[list[str]] = []

    def to_row(self) -> dict[str, str]:
        row: dict[str, str] = {}
        for col in self.CSV_COLUMNS:
            val = getattr(self, col)
            if isinstance(val, bool):
                row[col] = "true" if val else "false"
            elif val is None:
                row[col] = ""
            else:
                row[col] = str(val)
        return row


class Rule(CsvModel):
    CSV_COLUMNS = [
        "id", "interface", "direction", "family", "action", "source", "destination",
        "protocol", "dest_port", "state", "enabled", "log", "locked", "auto", "description",
    ]

    id: str
    interface: str
    # "through" = forward chain (traffic routed THROUGH the box, the default).
    # "to-firewall" = input chain (traffic addressed TO the box itself: management,
    # the box's own services). Lets anti-lockout be a real, visible rule.
    direction: Literal["through", "to-firewall"] = "through"
    # "both" matches IPv4 and IPv6 together in one accept rule (no nfproto filter,
    # icmp -> { icmp, ipv6-icmp }); it can't carry a single-family address. "any"
    # stays reserved for the locked Default Deny.
    family: Literal["ipv4", "ipv6", "both", "any"] = "ipv4"
    action: Literal["accept", "drop", "reject"]
    source: str = ""
    destination: str = ""
    protocol: str = ""
    dest_port: str = ""
    state: str = ""
    enabled: bool = True
    log: bool = False
    locked: bool = False
    # System-generated from interface/protocol config (DHCP client, SLAAC/DHCPv6).
    # Shown in the "Auto-generated rules" group; disable-able but not deletable.
    auto: bool = False
    description: str = ""

    @field_validator("protocol")
    @classmethod
    def _check_protocol(cls, v: str) -> str:
        if v not in PROTOCOLS:
            raise ValueError(
                f"'protocol' must be one of tcp, udp, tcp_udp, icmp, or blank for any "
                f"(got {v!r})."
            )
        return v

    @field_validator("state")
    @classmethod
    def _check_state(cls, v: str) -> str:
        norm = v.strip()
        if norm == "related,established":
            norm = "established,related"
        if norm not in STATES:
            raise ValueError(
                f"'state' must be blank (any), 'new', or 'established,related' (got {v!r})."
            )
        return norm

    @model_validator(mode="after")
    def _check_consistency(self) -> "Rule":
        # dest_port only makes sense for tcp/udp.
        if self.dest_port:
            if self.protocol not in {"tcp", "udp", "tcp_udp"}:
                raise ValueError(
                    "'dest_port' is only valid when 'protocol' is tcp, udp, or tcp_udp "
                    f"(this rule has protocol={self.protocol or 'any'!r}). "
                    "A port number has no meaning without TCP or UDP."
                )
            _validate_port_spec(self.dest_port)

        # source / destination address family must agree with the family column.
        for column in ("source", "destination"):
            value = getattr(self, column)
            if not value:
                continue
            version = _addr_version(value, column)
            if self.family == "both":
                raise ValueError(
                    f"this rule is family=ipv4+ipv6 but its {column!r} ({value}) is a "
                    f"single-family address. A combined rule can't carry an address: pick "
                    f"ipv4 or ipv6 to match an address, or leave {column} blank."
                )
            if self.family == "ipv4" and version == 6:
                raise ValueError(
                    f"this rule is family=ipv4 but its {column!r} ({value}) is an IPv6 "
                    f"address. Set family=ipv6, or use an IPv4 address."
                )
            if self.family == "ipv6" and version == 4:
                raise ValueError(
                    f"this rule is family=ipv6 but its {column!r} ({value}) is an IPv4 "
                    f"address. Set family=ipv4, or use an IPv6 address."
                )

        # interface=any and family=any are reserved for deny rows.
        if self.interface == "any" and self.action == "accept":
            raise ValueError(
                "interface 'any' is reserved for deny rules. An 'accept any' rule would "
                "defeat the per-interface model; pick a specific interface."
            )
        if self.family == "any" and self.action == "accept":
            raise ValueError(
                "family 'any' is reserved for deny rules; an accept rule must target "
                "ipv4 or ipv6."
            )
        return self


class Interface(CsvModel):
    CSV_COLUMNS = [
        "name", "device", "ipv4_address", "ipv4_gateway",
        "ipv6_address", "ipv6_gateway", "ipv6_ra", "ipv6_ra_dns", "ipv6_pd_hint",
        "enabled", "description",
    ]

    name: str
    device: str
    ipv4_address: str = "dhcp"
    ipv4_gateway: str = ""
    # IPv6 mirrors IPv4 but adds auto modes: '' = no IPv6 on this link, 'slaac' =
    # address from a Router Advertisement (NM method=auto), 'dhcp' = stateful DHCPv6
    # (NM method=dhcp), 'pd' = receive a delegated sub-prefix from the upstream and act
    # as the downstream router (NM method=shared, which assigns a /64 and sends RAs), or
    # a CIDR like 2001:db8::1/64 = static.
    ipv6_address: str = ""
    ipv6_gateway: str = ""
    # Advertise this interface's static IPv6 prefix via Router Advertisements so
    # clients autoconfigure (SLAAC). Only meaningful with a static ipv6_address.
    ipv6_ra: bool = False
    # Per-interface RDNSS (RFC 8106): IPv6 DNS server(s) advertised in this link's Router
    # Advertisements (comma-separated bare v6 IPs). Only meaningful with ipv6_ra on; lets
    # SLAAC-only clients learn DNS without DHCPv6. Empty = no RA DNS (clients fall back to
    # the global option6:dns-server, i.e. the DNS-page client6 entries).
    ipv6_ra_dns: str = ""
    # DHCPv6 prefix-delegation size hint, e.g. '::/56'. Set on the uplink (a slaac/dhcp
    # link) to request a prefix of that length from upstream; empty = no hint (the server
    # default size). Downstream links use ipv6_address='pd' to receive a sub-prefix.
    ipv6_pd_hint: str = ""
    enabled: bool = True
    description: str = ""

    @field_validator("ipv4_address")
    @classmethod
    def _check_address(cls, v: str) -> str:
        if v in ("", "dhcp"):
            return v
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(
                f"'ipv4_address' must be a CIDR like 10.0.0.1/24 or the literal 'dhcp' "
                f"(got {v!r})."
            )
        return v

    @field_validator("ipv4_gateway")
    @classmethod
    def _check_gateway(cls, v: str) -> str:
        if v:
            try:
                ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"'ipv4_gateway' must be a bare IP address (got {v!r}).")
        return v

    @field_validator("ipv6_address")
    @classmethod
    def _check_ipv6_address(cls, v: str) -> str:
        if v in ("", "slaac", "dhcp", "pd"):
            return v
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(
                f"'ipv6_address' must be an IPv6 CIDR like 2001:db8::1/64, the literal "
                f"'slaac', 'dhcp', or 'pd', or empty (got {v!r})."
            )
        if net.version != 6:
            raise ValueError(
                f"'ipv6_address' must be an IPv6 CIDR, not IPv4 (got {v!r}). Use the "
                f"'ipv4_address' field for IPv4."
            )
        return v

    @field_validator("ipv6_pd_hint")
    @classmethod
    def _check_pd_hint(cls, v: str) -> str:
        if v:
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise ValueError(
                    f"'ipv6_pd_hint' must be an IPv6 prefix-length hint like '::/56' "
                    f"(got {v!r})."
                )
            if net.version != 6:
                raise ValueError(
                    f"'ipv6_pd_hint' must be an IPv6 prefix, not IPv4 (got {v!r})."
                )
        return v

    @field_validator("ipv6_ra_dns")
    @classmethod
    def _check_ra_dns(cls, v: str) -> str:
        """One or more bare IPv6 addresses, comma-separated (advertised as RA RDNSS)."""
        parts = [p.strip() for p in v.split(",") if p.strip()]
        for part in parts:
            try:
                addr = ipaddress.ip_address(part)
            except ValueError:
                raise ValueError(
                    f"'ipv6_ra_dns' must be one or more bare IPv6 addresses, comma-separated "
                    f"(got {v!r})."
                )
            if addr.version != 6:
                raise ValueError(f"'ipv6_ra_dns' must be IPv6, not IPv4 (got {part!r}).")
        return ",".join(parts)

    @field_validator("ipv6_gateway")
    @classmethod
    def _check_ipv6_gateway(cls, v: str) -> str:
        if v:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"'ipv6_gateway' must be a bare IPv6 address (got {v!r}).")
            if addr.version != 6:
                raise ValueError(
                    f"'ipv6_gateway' must be an IPv6 address, not IPv4 (got {v!r})."
                )
        return v


class DhcpScope(CsvModel):
    CSV_COLUMNS = [
        "interface", "range_start", "range_end", "lease_time",
        "gateway", "dns", "ipv6_range_start", "ipv6_range_end", "ipv6_dns",
        "mode", "relay_server", "enabled", "description",
    ]

    interface: str
    # The IPv4 pool is optional so a scope can be IPv6-only; a scope must carry at
    # least one family's range (checked below).
    range_start: str = ""
    range_end: str = ""
    lease_time: str = "12h"
    gateway: str = ""
    dns: str = ""
    # Stateful DHCPv6 pool (handed out when IPv6 mode is on). Empty = no DHCPv6.
    ipv6_range_start: str = ""
    ipv6_range_end: str = ""
    # Per-scope IPv6 DNS server(s) advertised to this scope's DHCPv6 clients (bare v6
    # IPs, comma-separated). Empty = fall back to the global IPv6 client DNS (the DNS
    # page's client6 entries). Rendered as a scope-tagged option6:dns-server.
    ipv6_dns: str = ""
    # 'server' = the box serves DHCP from the range(s) above (default). 'relay' = the box
    # relays DHCP on this interface to a central server (relay_server) instead of serving
    # leases itself, via dnsmasq dhcp-relay. relay_server's family (v4/v6) picks which.
    mode: Literal["server", "relay"] = "server"
    relay_server: str = ""
    enabled: bool = True
    description: str = ""

    @field_validator("relay_server")
    @classmethod
    def _check_relay_server(cls, v: str) -> str:
        if v:
            try:
                ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(
                    f"'relay_server' must be a bare IP address (the upstream DHCP server), "
                    f"got {v!r}."
                )
        return v

    @field_validator("range_start", "range_end", "gateway")
    @classmethod
    def _check_ip(cls, v: str) -> str:
        if v:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"expected a bare IPv4 address (got {v!r}).")
            if addr.version != 4:
                raise ValueError(f"expected a bare IPv4 address, not IPv6 (got {v!r}).")
        return v

    @field_validator("ipv6_range_start", "ipv6_range_end")
    @classmethod
    def _check_ipv6(cls, v: str) -> str:
        if v:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"expected a bare IPv6 address (got {v!r}).")
            if addr.version != 6:
                raise ValueError(f"expected a bare IPv6 address, not IPv4 (got {v!r}).")
        return v

    @field_validator("ipv6_dns")
    @classmethod
    def _check_ipv6_dns(cls, v: str) -> str:
        """One or more bare IPv6 addresses, comma-separated (handed to dnsmasq's
        option6:dns-server)."""
        parts = [p.strip() for p in v.split(",") if p.strip()]
        for part in parts:
            try:
                addr = ipaddress.ip_address(part)
            except ValueError:
                raise ValueError(
                    f"DHCP 'ipv6_dns' must be one or more bare IPv6 addresses, comma-separated "
                    f"(got {v!r})."
                )
            if addr.version != 6:
                raise ValueError(f"DHCP 'ipv6_dns' must be IPv6, not IPv4 (got {part!r}).")
        return ",".join(parts)

    @model_validator(mode="after")
    def _check_ranges(self) -> "DhcpScope":
        if self.mode == "relay":
            if not self.relay_server:
                raise ValueError(
                    "a DHCP relay scope needs a 'relay_server' (the upstream DHCP server)."
                )
            if self.range_start or self.ipv6_range_start:
                raise ValueError(
                    "a DHCP relay scope must not also define a pool range: relay forwards to "
                    "the upstream server instead of serving leases here."
                )
            return self
        if bool(self.range_start) != bool(self.range_end):
            raise ValueError("an IPv4 DHCP range needs both a start and an end address.")
        if bool(self.ipv6_range_start) != bool(self.ipv6_range_end):
            raise ValueError("an IPv6 DHCP range needs both a start and an end address.")
        if not (self.range_start or self.ipv6_range_start):
            raise ValueError("a DHCP scope needs at least an IPv4 or an IPv6 range (or mode=relay).")
        return self

    @field_validator("dns")
    @classmethod
    def _check_dns(cls, v: str) -> str:
        """One or more bare IPs, comma-separated (handed straight to dnsmasq's
        option:dns-server, which accepts a comma list). Normalizes whitespace."""
        parts = [p.strip() for p in v.split(",") if p.strip()]
        for part in parts:
            try:
                ipaddress.ip_address(part)
            except ValueError:
                raise ValueError(
                    f"DHCP 'dns' must be one or more bare IPs, comma-separated for multiple "
                    f"(got {v!r})."
                )
        return ",".join(parts)


class DnsEntry(CsvModel):
    CSV_COLUMNS = ["type", "record", "name", "address", "enabled", "description"]

    # Entry kind: 'upstream' (a resolver the box forwards to), 'host' (a local DNS
    # record), or 'client6' (an IPv6 DNS server advertised to SLAAC/DHCPv6 clients).
    type: Literal["upstream", "host", "client6"]
    # DNS record type for a 'host' entry. A/AAAA map a name to an IP; CNAME/MX/TXT/
    # PTR map a name to a hostname or text value. Ignored for upstream/client6.
    record: Literal["A", "AAAA", "CNAME", "MX", "TXT", "PTR"] = "A"
    name: str = ""
    # The value: an IP (A/AAAA/upstream/client6) or a hostname/text (CNAME/MX/TXT/PTR).
    address: str = ""
    enabled: bool = True
    description: str = ""

    @model_validator(mode="before")
    @classmethod
    def _default_record(cls, data):
        # Legacy rows (no 'record' column): derive A/AAAA from the value's family so
        # an old IPv6 host record keeps its AAAA meaning.
        if isinstance(data, dict) and not data.get("record"):
            try:
                v6 = ipaddress.ip_address(data.get("address", "")).version == 6
            except ValueError:
                v6 = False
            data = {**data, "record": "AAAA" if v6 else "A"}
        return data

    @model_validator(mode="after")
    def _check_entry(self) -> "DnsEntry":
        if self.type in ("upstream", "client6"):
            try:
                addr = ipaddress.ip_address(self.address)
            except ValueError:
                raise ValueError(f"a {self.type} DNS entry needs a bare IP (got {self.address!r}).")
            if self.type == "client6" and addr.version != 6:
                raise ValueError("an IPv6 client-DNS entry must be an IPv6 address.")
            return self
        # host record
        if not self.name:
            raise ValueError("a host DNS record needs a 'name' (the hostname).")
        if self.record in ("A", "AAAA"):
            try:
                addr = ipaddress.ip_address(self.address)
            except ValueError:
                raise ValueError(
                    f"an {self.record} record's value must be an IP address (got {self.address!r})."
                )
            want = 4 if self.record == "A" else 6
            if addr.version != want:
                raise ValueError(f"an {self.record} record needs an IPv{want} address (got {self.address!r}).")
        elif not self.address:
            raise ValueError(f"a {self.record} record needs a value (a hostname or text).")
        return self


class Route(CsvModel):
    CSV_COLUMNS = ["destination", "gateway", "interface", "enabled", "description"]

    destination: str
    gateway: str
    interface: str = ""
    enabled: bool = True
    description: str = ""

    @field_validator("destination")
    @classmethod
    def _check_dest(cls, v: str) -> str:
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"route 'destination' must be a CIDR (got {v!r}).")
        return v

    @field_validator("gateway")
    @classmethod
    def _check_gw(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"route 'gateway' must be a bare IP (got {v!r}).")
        return v

    @model_validator(mode="after")
    def _check_families_agree(self) -> "Route":
        # A v6 prefix cannot be reached through a v4 next-hop (and vice versa);
        # NetworkManager would reject the keyfile, so catch it as a teaching error.
        if _addr_version(self.destination, "destination") != _addr_version(self.gateway, "gateway"):
            raise ValueError(
                f"route destination {self.destination!r} and gateway {self.gateway!r} must be "
                f"the same IP family (both IPv4 or both IPv6)."
            )
        return self


class PortForward(CsvModel):
    """Destination NAT: forward an external proto/port arriving on `interface` to an
    internal host:port. One single port (not a range) per entry; the internal host may
    be IPv4 or IPv6 (a v6 forward renders only when IPv6 is in scope)."""

    CSV_COLUMNS = [
        "interface", "protocol", "external_port", "internal_ip",
        "internal_port", "source", "enabled", "description",
    ]

    interface: str = "WAN"
    protocol: Literal["tcp", "udp"] = "tcp"
    external_port: str
    internal_ip: str
    internal_port: str = ""  # blank = same as external_port
    source: str = ""
    enabled: bool = True
    description: str = ""

    @model_validator(mode="after")
    def _check(self) -> "PortForward":
        for value, name in ((self.external_port, "external_port"), (self.internal_port, "internal_port")):
            if name == "internal_port" and not value:
                continue  # blank internal_port = same port as external
            if not value.isdigit() or not (1 <= int(value) <= 65535):
                raise ValueError(f"port forward '{name}' must be a single port 1-65535 (got {value!r}).")
        try:
            addr = ipaddress.ip_address(self.internal_ip)
        except ValueError:
            raise ValueError(f"port forward 'internal_ip' must be a bare IP (got {self.internal_ip!r}).")
        if self.source:
            try:
                net = ipaddress.ip_network(self.source, strict=False)
            except ValueError:
                raise ValueError(f"port forward 'source' must be blank (any) or a CIDR (got {self.source!r}).")
            if net.version != addr.version:
                raise ValueError(
                    f"port forward 'source' ({self.source}) must be the same IP family as "
                    f"internal_ip ({self.internal_ip})."
                )
        return self


class NatMasq(CsvModel):
    """A source network that gets masqueraded (source-NAT) out the WAN. Replaces the
    blanket 'masquerade everything leaving the WAN' with an explicit per-network list."""

    CSV_COLUMNS = ["network", "enabled", "description"]

    network: str
    enabled: bool = True
    description: str = ""

    @field_validator("network")
    @classmethod
    def _check_network(cls, v: str) -> str:
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"NAT 'network' must be a CIDR like 10.0.0.0/24 (got {v!r}).")
        return v


class Nptv6(CsvModel):
    """A stateless 1:1 IPv6 prefix translation (NPTv6, RFC 6296): an internal prefix is
    rewritten to an external (globally routable) prefix on the way out the boundary
    interface, and back on the way in, preserving the host bits. Rendered via nftables
    `snat`/`dnat ip6 prefix` (NETMAP-style), so unlike NAT66 masquerade it is 1:1 and
    address-transparent. The two prefixes must be the same length for a 1:1 map."""

    CSV_COLUMNS = ["internal_prefix", "external_prefix", "interface", "enabled", "description"]

    internal_prefix: str
    external_prefix: str
    interface: str = "WAN"
    enabled: bool = True
    description: str = ""

    @field_validator("internal_prefix", "external_prefix")
    @classmethod
    def _check_prefix(cls, v: str) -> str:
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"NPTv6 prefix must be an IPv6 CIDR like fd00:1:2::/48 (got {v!r}).")
        if net.version != 6:
            raise ValueError(f"NPTv6 prefix must be IPv6, not IPv4 (got {v!r}). Use NAT for IPv4.")
        return v

    @model_validator(mode="after")
    def _check_equal_length(self) -> "Nptv6":
        il = ipaddress.ip_network(self.internal_prefix, strict=False).prefixlen
        el = ipaddress.ip_network(self.external_prefix, strict=False).prefixlen
        if il != el:
            raise ValueError(
                f"NPTv6 is a 1:1 map, so internal and external prefixes must be the same "
                f"length (got /{il} and /{el})."
            )
        return self


# Reserved zone names that are implicit (never stored as a zones.csv row): 'firewall'
# is the box itself (a policy whose to-zone is 'firewall' maps to a to-firewall/input
# rule), and 'any' is the wildcard used by the locked Default Deny / "to anywhere".
RESERVED_ZONES = {"any", "firewall"}


class Zone(CsvModel):
    """A named group of interfaces (the zone-based firewall lens over rules.csv, F8).

    Zones are an organizational VIEW: rules.csv stays the single source of truth that
    renders to nft. A zone just records which logical interfaces belong together, so the
    Zones page can present the firewall as a from-zone -> to-zone policy matrix. The two
    reserved zones ('any', 'firewall') are implicit and must not appear as rows here.
    """

    CSV_COLUMNS = ["name", "interfaces", "description"]

    name: str
    # Comma-separated logical interface names (e.g. "LAN,OPT1"). Empty = an empty zone.
    interfaces: str = ""
    description: str = ""

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            raise ValueError("a zone needs a name.")
        if v.lower() in RESERVED_ZONES:
            raise ValueError(
                f"{v!r} is a reserved zone name ('any' = the Default Deny wildcard, "
                f"'firewall' = the box itself); pick another name like 'trust' or 'dmz'."
            )
        if not all(c.isalnum() or c in "-_" for c in v):
            raise ValueError(
                f"a zone name may only use letters, digits, '-' and '_' (got {v!r})."
            )
        return v

    @field_validator("interfaces")
    @classmethod
    def _check_interfaces(cls, v: str) -> str:
        # Normalize whitespace; membership/existence is checked cross-file in validators.
        return ",".join(p.strip() for p in v.split(",") if p.strip())

    def members(self) -> list[str]:
        """The zone's interface names as a clean list."""
        return [p.strip() for p in self.interfaces.split(",") if p.strip()]


class User(CsvModel):
    CSV_COLUMNS = ["username", "password"]

    username: str
    password: str


class Settings(BaseModel):
    """Typed view of the key/value settings.csv, preserving unknown keys."""

    model_config = ConfigDict(extra="ignore")

    # Protocol focus for the whole UI: 'ipv4' = IPv4 only, 'both' = dual-stack,
    # 'ipv6' = IPv6 only. A teaching aid so students see one protocol at a time.
    # ipv6_enabled / ipv4_enabled below are derived from this and still gate
    # rendering (so the old ipv6_enabled semantics are preserved: v6 renders only
    # in 'both'/'ipv6'). IPv6-only mode hides the IPv4 UI but does NOT tear down
    # IPv4 rendering (management/anti-lockout rules are IPv4).
    protocol_mode: Literal["ipv4", "both", "ipv6"] = "ipv4"
    nat_enabled: bool = True
    # IPv6 feature masters, shown as checkboxes under Protocol when IPv6 is in scope.
    # Both default off (master-enable + reveal): when on the feature renders AND its
    # per-interface controls appear; when off the controls are hidden and the renderers
    # ignore it. ipv6_nat_enabled gates IPv6 masquerade (NAT66; most v6 nets route
    # without NAT). ipv6_pd_enabled gates DHCPv6 prefix delegation (the Interfaces PD
    # mode + hint).
    ipv6_nat_enabled: bool = False
    ipv6_pd_enabled: bool = False
    # NAT64 (stateful, via the Jool kernel module): IPv6-only clients reach the IPv4
    # internet. Off by default. nat64_prefix is the translation prefix (the well-known
    # 64:ff9b::/96 by default); nat64_pool4 is the IPv4 source pool for translated
    # traffic (empty = use the WAN interface's IPv4 at apply time); nat64_dns64 is the
    # DNS64 resolver advertised to v6-only clients (dnsmasq has no DNS64, so we point
    # clients at a resolver that synthesizes AAAA through the prefix).
    nat64_enabled: bool = False
    nat64_prefix: str = "64:ff9b::/96"
    nat64_pool4: str = ""
    nat64_dns64: str = "2001:4860:4860::6464"
    # SSH server (sshd) on the box. Off by default: a firewall appliance should not
    # expose SSH unless the admin deliberately turns it on.
    ssh_enabled: bool = False
    # Which logical interfaces sshd binds to, as a comma-separated list of interface
    # names (e.g. "LAN,OPT1"). Empty means listen on all interfaces (sshd default).
    ssh_listen: str = ""
    # Zones page (F8): reveal the zone-based firewall view and its sidebar entry. Off by
    # default. Purely a UI toggle - zones are a lens over the rules and never render, so
    # this changes nothing the firewall does.
    zones_enabled: bool = False
    commit_confirm_timeout: int = 120
    extras: dict[str, str] = {}

    @model_validator(mode="before")
    @classmethod
    def _accept_ipv6_enabled(cls, data):
        # Back-compat: callers (and the pre-protocol_mode settings.csv) may pass
        # ipv6_enabled instead of protocol_mode. Map True -> 'both', False -> 'ipv4'
        # unless an explicit protocol_mode is given.
        if isinstance(data, dict) and "protocol_mode" not in data and "ipv6_enabled" in data:
            v = data["ipv6_enabled"]
            on = v if isinstance(v, bool) else str(v).strip().lower() in ("true", "1", "yes")
            data = {**data, "protocol_mode": "both" if on else "ipv4"}
        return data

    @field_validator("nat64_prefix")
    @classmethod
    def _check_nat64_prefix(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            return "64:ff9b::/96"
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise ValueError(f"'nat64_prefix' must be an IPv6 CIDR like 64:ff9b::/96 (got {v!r}).")
        if net.version != 6:
            raise ValueError(f"'nat64_prefix' must be IPv6, not IPv4 (got {v!r}).")
        # Jool only accepts these pool6 prefix lengths (RFC 6052).
        if net.prefixlen not in (32, 40, 48, 56, 64, 96):
            raise ValueError(
                f"'nat64_prefix' length /{net.prefixlen} is not allowed; Jool requires "
                f"/32, /40, /48, /56, /64, or /96 (the well-known prefix is 64:ff9b::/96)."
            )
        return v

    @field_validator("nat64_pool4")
    @classmethod
    def _check_nat64_pool4(cls, v: str) -> str:
        v = (v or "").strip()
        if v:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"'nat64_pool4' must be a bare IPv4 address or empty (got {v!r}).")
            if addr.version != 4:
                raise ValueError(f"'nat64_pool4' must be IPv4, not IPv6 (got {v!r}).")
        return v

    @field_validator("nat64_dns64")
    @classmethod
    def _check_nat64_dns64(cls, v: str) -> str:
        v = (v or "").strip()
        if v:
            try:
                addr = ipaddress.ip_address(v)
            except ValueError:
                raise ValueError(f"'nat64_dns64' must be a bare IPv6 address or empty (got {v!r}).")
            if addr.version != 6:
                raise ValueError(f"'nat64_dns64' must be an IPv6 address (got {v!r}).")
        return v

    @property
    def ipv6_enabled(self) -> bool:
        return self.protocol_mode in ("both", "ipv6")

    @property
    def ipv4_enabled(self) -> bool:
        return self.protocol_mode in ("both", "ipv4")

    @classmethod
    def from_rows(cls, rows: list[dict[str, str]]) -> "Settings":
        kv = {r["key"]: r["value"] for r in rows}
        known = {"protocol_mode", "ipv6_enabled", "nat_enabled", "ipv6_nat_enabled",
                 "ipv6_pd_enabled", "nat64_enabled", "nat64_prefix", "nat64_pool4",
                 "nat64_dns64", "ssh_enabled", "ssh_listen", "zones_enabled",
                 "commit_confirm_timeout"}
        extras = {k: v for k, v in kv.items() if k not in known}
        if "protocol_mode" in kv:
            mode = kv["protocol_mode"]
        else:  # migrate the old ipv6_enabled bool
            on = kv.get("ipv6_enabled", "false").strip().lower() in ("true", "1", "yes")
            mode = "both" if on else "ipv4"
        return cls(
            protocol_mode=mode,
            nat_enabled=kv.get("nat_enabled", "true"),
            ipv6_nat_enabled=kv.get("ipv6_nat_enabled", "false"),
            ipv6_pd_enabled=kv.get("ipv6_pd_enabled", "false"),
            nat64_enabled=kv.get("nat64_enabled", "false"),
            nat64_prefix=kv.get("nat64_prefix", "64:ff9b::/96"),
            nat64_pool4=kv.get("nat64_pool4", ""),
            nat64_dns64=kv.get("nat64_dns64", "2001:4860:4860::6464"),
            ssh_enabled=kv.get("ssh_enabled", "false"),
            ssh_listen=kv.get("ssh_listen", ""),
            zones_enabled=kv.get("zones_enabled", "false"),
            commit_confirm_timeout=int(kv.get("commit_confirm_timeout", "120")),
            extras=extras,
        )

    def to_rows(self) -> list[dict[str, str]]:
        rows = [
            {"key": "protocol_mode", "value": self.protocol_mode},
            {"key": "nat_enabled", "value": "true" if self.nat_enabled else "false"},
            {"key": "ipv6_nat_enabled", "value": "true" if self.ipv6_nat_enabled else "false"},
            {"key": "ipv6_pd_enabled", "value": "true" if self.ipv6_pd_enabled else "false"},
            {"key": "nat64_enabled", "value": "true" if self.nat64_enabled else "false"},
            {"key": "nat64_prefix", "value": self.nat64_prefix},
            {"key": "nat64_pool4", "value": self.nat64_pool4},
            {"key": "nat64_dns64", "value": self.nat64_dns64},
            {"key": "ssh_enabled", "value": "true" if self.ssh_enabled else "false"},
            {"key": "ssh_listen", "value": self.ssh_listen},
            {"key": "zones_enabled", "value": "true" if self.zones_enabled else "false"},
            {"key": "commit_confirm_timeout", "value": str(self.commit_confirm_timeout)},
        ]
        rows.extend({"key": k, "value": v} for k, v in self.extras.items())
        return rows

    def ssh_listen_names(self) -> list[str]:
        """ssh_listen parsed into a clean list of interface names (empty = all)."""
        return [n.strip() for n in self.ssh_listen.split(",") if n.strip()]
