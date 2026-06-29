"""settings.csv (nat64_*) + the WAN IPv4 -> a Jool NAT64 instance config (JSON).

Rendered, never tracked. Jool is an in-kernel stateful NAT64 translator: IPv6-only
clients send to the NAT64 prefix (the well-known 64:ff9b::/96 by default), Jool
rewrites those packets to IPv4 sourced from pool4 (the box's WAN address) and out the
uplink, so v6-only clients reach the IPv4 internet. The apply step loads this with
`jool file handle <file>`. DNS64 (synthesizing AAAA through the prefix so v6-only
clients resolve v4-only names) is handled separately by advertising a DNS64 resolver
to clients - see the dnsmasq renderer - because dnsmasq itself cannot do DNS64.
"""

from __future__ import annotations

import json

from .. import config
from ..models import Settings

# Transport-port range Jool draws v4 source ports from (avoids the low/privileged range).
_PORT_RANGE = "61001-65535"


def render_jool(settings: Settings, wan_ipv4: str | None = None) -> str:
    """Return the Jool NAT64 JSON config, or "" when NAT64 is off / not renderable.

    pool4 (the IPv4 source for translated traffic) is nat64_pool4 when set, else the
    resolved WAN IPv4. With neither there is no v4 source to translate to, so we render
    nothing and the apply step simply ensures the instance is removed.
    """
    if not settings.nat64_enabled:
        return ""
    pool4 = (settings.nat64_pool4 or "").strip() or (wan_ipv4 or "").strip()
    if not pool4:
        return ""
    prefix = (settings.nat64_prefix or "64:ff9b::/96").strip()
    cfg = {
        "instance": config.JOOL_INSTANCE,
        "framework": "netfilter",
        "global": {"pool6": prefix},
        "pool4": [
            {"protocol": "TCP", "prefix": f"{pool4}/32", "port range": _PORT_RANGE},
            {"protocol": "UDP", "prefix": f"{pool4}/32", "port range": _PORT_RANGE},
            {"protocol": "ICMP", "prefix": f"{pool4}/32", "port range": "0-65535"},
        ],
    }
    return json.dumps(cfg, indent=2) + "\n"
