"""Enumerate kernel NICs and build the default interface list.

Convention (the same one setup.sh uses at provision time and the UI exposes as a
button): the NICs are taken in sorted order and named 1st = WAN, 2nd = LAN, and
every NIC after that = OPT1, OPT2, ... So a fresh box lists every interface it has,
not just two.
"""

from __future__ import annotations

import os

from .models import Interface

_VIRTUAL_PREFIXES = ("docker", "veth", "br-", "virbr", "tun", "tap", "vnet", "lo")


def kernel_devices() -> list[dict]:
    """Real kernel NICs (excludes loopback and virtual interfaces), sorted."""
    base = "/sys/class/net"
    devices: list[dict] = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return devices
    for n in names:
        if n == "lo" or n.startswith(_VIRTUAL_PREFIXES):
            continue
        try:
            state = open(os.path.join(base, n, "operstate")).read().strip()
        except OSError:
            state = "unknown"
        devices.append({"device": n, "state": state})
    return devices


def build_interfaces_from_nics() -> list[Interface]:
    """Map detected NICs onto logical interfaces: WAN, LAN, OPT1, OPT2, ..."""
    result: list[Interface] = []
    for idx, dev in enumerate(kernel_devices()):
        device = dev["device"]
        if idx == 0:
            result.append(Interface(name="WAN", device=device,
                                     ipv4_address="dhcp", description="Uplink"))
        elif idx == 1:
            result.append(Interface(name="LAN", device=device,
                                     ipv4_address="10.0.0.254/24", description="Internal network"))
        else:
            n = idx - 1
            result.append(Interface(name=f"OPT{n}", device=device,
                                     ipv4_address="", description=f"Optional {n}"))
    return result
