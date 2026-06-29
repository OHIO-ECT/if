"""Pure renderers: config tree (in) -> service config text (out), no side effects.

Purity is deliberate - it makes the compiled output golden-file testable and keeps
the "intent is CSV, implementation is rendered" boundary crisp.
"""

from .dnsmasq import render_dnsmasq
from .jool import render_jool
from .networkmanager import render_networkmanager
from .nft import interface_device_map, render_nft
from .sshd import render_sshd

__all__ = [
    "render_nft",
    "interface_device_map",
    "render_dnsmasq",
    "render_networkmanager",
    "render_sshd",
    "render_jool",
]
