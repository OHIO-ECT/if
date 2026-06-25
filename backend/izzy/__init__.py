"""Izzy Firewall (IF) backend daemon.

A teaching firewall for university networking labs. The CSV config tree is the
single source of truth; this daemon compiles ("renders") it into live service
configs (nftables, dnsmasq, systemd-networkd), validates, then applies.
"""

__version__ = "1.0.0"
