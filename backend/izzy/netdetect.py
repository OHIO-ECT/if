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
    """Map detected NICs onto logical interfaces: WAN, LAN, OPT1, OPT2, ...

    DESTRUCTIVE: builds a fresh list with default addressing (WAN=dhcp,
    LAN=10.0.0.254/24, OPT=blank). Used to seed a brand-new box and behind the
    UI's "Populate from system NICs" button. For an already-configured box use
    remap_interface_devices(), which preserves addressing.
    """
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


def remap_interface_devices(existing: list[Interface]) -> tuple[list[Interface], bool]:
    """Re-pin each logical interface to the present kernel NICs BY POSITION, keeping
    every other field (name, addressing, gateway, enabled, description) intact.

    This is the non-destructive counterpart to build_interfaces_from_nics(): it
    repairs the device bindings after the NICs are renamed (e.g. ens*->eth* when
    net.ifnames=0 lands, or on a GNS3 clone) without resetting the student's
    addressing. The positional convention (1st NIC = WAN, 2nd = LAN, rest = OPT)
    matches the stored row order, so index i maps to interface i.

    Surplus NICs beyond the existing rows are appended as OPTn (blank addressing,
    the same shape build_interfaces_from_nics uses). Rows with no matching NIC
    (fewer NICs than rows) are left untouched - their keyfile simply won't
    activate, which is non-destructive.

    Returns (new_list, changed) where changed is True iff any device binding moved
    or a row was appended.
    """
    devices = [d["device"] for d in kernel_devices()]
    result: list[Interface] = []
    changed = False

    for idx, iface in enumerate(existing):
        if idx < len(devices) and iface.device != devices[idx]:
            result.append(iface.model_copy(update={"device": devices[idx]}))
            changed = True
        else:
            result.append(iface)

    # Extra NICs the existing list does not cover -> new OPT rows.
    existing_opts = sum(1 for i in existing if i.name.upper().startswith("OPT"))
    for extra_idx in range(len(existing), len(devices)):
        existing_opts += 1
        result.append(Interface(name=f"OPT{existing_opts}", device=devices[extra_idx],
                                 ipv4_address="", description=f"Optional {existing_opts}"))
        changed = True

    return result, changed
