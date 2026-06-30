"""Global settings (key/value): protocol_mode, nat_enabled, ssh, commit-confirm timeout."""

from __future__ import annotations

from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ValidationError

from ...autorules import sync_auto_rules
from ...models import DnsEntry, Settings
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/settings", tags=["settings"], dependencies=[Depends(require_auth)])

# Seeded as active upstreams the first time IPv6 is enabled (the v6 counterparts of
# Google Public DNS 8.8.8.8 / 8.8.4.4).
GOOGLE_IPV6_DNS = ["2001:4860:4860::8888", "2001:4860:4860::8844"]


def _ensure_google_ipv6_upstreams(store: CsvStore) -> None:
    """Add the Google IPv6 DNS upstreams if not already present (idempotent by address)."""
    dns = store.load_dns()
    have = {d.address for d in dns}
    added = False
    for addr in GOOGLE_IPV6_DNS:
        if addr not in have:
            dns.append(DnsEntry(type="upstream", record="AAAA", address=addr,
                                description="Google IPv6 DNS"))
            added = True
    if added:
        store.save_dns(dns)


def _default_wan_slaac(store: CsvStore) -> None:
    """On first IPv6 enable, default the WAN interface to SLAAC (the uplink usually
    learns its v6 address + gateway from the upstream router's RA). Only when WAN has
    no IPv6 set yet, so an explicit static / DHCPv6 choice is never overridden."""
    ifaces = store.load_interfaces()
    changed = False
    for i, iface in enumerate(ifaces):
        if iface.name == "WAN" and not (iface.ipv6_address or "").strip():
            ifaces[i] = iface.model_copy(update={"ipv6_address": "slaac"})
            changed = True
    if changed:
        store.save_interfaces(ifaces)


def _ensure_ducky_aaaa(store: CsvStore) -> None:
    """On first IPv6 enable, mirror the default ducky.lab A record with an AAAA so the
    teaching host resolves over IPv6 too. Idempotent: only added when a host A record named
    'ducky.lab' exists and no AAAA for it does yet. The address is a documentation-prefix
    placeholder (2001:db8::5, mirroring the A's .5 host) for the admin to repoint."""
    dns = store.load_dns()
    has_a = any(d.type == "host" and d.record == "A" and d.name == "ducky.lab" for d in dns)
    has_aaaa = any(d.type == "host" and d.record == "AAAA" and d.name == "ducky.lab" for d in dns)
    if has_a and not has_aaaa:
        dns.append(DnsEntry(type="host", record="AAAA", name="ducky.lab", address="2001:db8::5",
                            description="Static AAAA record"))
        store.save_dns(dns)


class SettingsUpdate(BaseModel):
    # Protocol focus: 'ipv4' | 'both' | 'ipv6'. ipv6_enabled is still accepted for
    # back-compat (true -> 'both', false -> 'ipv4').
    protocol_mode: Optional[Literal["ipv4", "both", "ipv6"]] = None
    ipv6_enabled: Optional[bool] = None
    nat_enabled: Optional[bool] = None
    ipv6_nat_enabled: Optional[bool] = None
    ipv6_pd_enabled: Optional[bool] = None
    nat64_enabled: Optional[bool] = None
    nat64_prefix: Optional[str] = None
    nat64_pool4: Optional[str] = None
    nat64_dns64: Optional[str] = None
    ssh_enabled: Optional[bool] = None
    # Interface names sshd should listen on; empty list = all interfaces.
    ssh_listen: Optional[List[str]] = None
    # Show the Zones page (F8) + its sidebar entry. UI-only.
    zones_enabled: Optional[bool] = None
    commit_confirm_timeout: Optional[int] = None


def _view(s) -> dict:
    return {
        "protocol_mode": s.protocol_mode,
        "ipv4_enabled": s.ipv4_enabled,
        "ipv6_enabled": s.ipv6_enabled,
        "nat_enabled": s.nat_enabled,
        "ipv6_nat_enabled": s.ipv6_nat_enabled,
        "ipv6_pd_enabled": s.ipv6_pd_enabled,
        "nat64_enabled": s.nat64_enabled,
        "nat64_prefix": s.nat64_prefix,
        "nat64_pool4": s.nat64_pool4,
        "nat64_dns64": s.nat64_dns64,
        "ssh_enabled": s.ssh_enabled,
        "ssh_listen": s.ssh_listen_names(),
        "zones_enabled": s.zones_enabled,
        "commit_confirm_timeout": s.commit_confirm_timeout,
        **s.extras,
    }


@router.get("")
def get_settings() -> dict:
    return _view(CsvStore().load_settings())


@router.patch("")
def update_settings(body: SettingsUpdate) -> dict:
    store = CsvStore()
    s = store.load_settings()
    was_ipv6 = s.ipv6_enabled
    if body.protocol_mode is not None:
        s.protocol_mode = body.protocol_mode
    elif body.ipv6_enabled is not None:  # back-compat alias
        s.protocol_mode = "both" if body.ipv6_enabled else "ipv4"
    if body.nat_enabled is not None:
        s.nat_enabled = body.nat_enabled
    if body.ipv6_nat_enabled is not None:
        s.ipv6_nat_enabled = body.ipv6_nat_enabled
    if body.ipv6_pd_enabled is not None:
        s.ipv6_pd_enabled = body.ipv6_pd_enabled
    # NAT64 (validated by the Settings field validators on assignment).
    if body.nat64_enabled is not None:
        s.nat64_enabled = body.nat64_enabled
    if body.nat64_prefix is not None:
        s.nat64_prefix = body.nat64_prefix
    if body.nat64_pool4 is not None:
        s.nat64_pool4 = body.nat64_pool4
    if body.nat64_dns64 is not None:
        s.nat64_dns64 = body.nat64_dns64
    if body.zones_enabled is not None:
        s.zones_enabled = body.zones_enabled
    if body.ssh_enabled is not None:
        s.ssh_enabled = body.ssh_enabled
    if body.ssh_listen is not None:
        names = [n.strip() for n in body.ssh_listen if n.strip()]
        valid = {i.name for i in store.load_interfaces()}
        unknown = [n for n in names if n not in valid]
        if unknown:
            raise HTTPException(422, f"unknown interface(s) for ssh_listen: {', '.join(unknown)}")
        s.ssh_listen = ",".join(names)
    if body.commit_confirm_timeout is not None:
        if body.commit_confirm_timeout < 5:
            raise HTTPException(422, "commit_confirm_timeout must be at least 5 seconds.")
        s.commit_confirm_timeout = body.commit_confirm_timeout
    # Settings has no validate-on-assignment, so re-run the field validators the way a
    # load would (round-trip through to_rows/from_rows). A bad NAT64 prefix/address is
    # then a 422 here, not a value that bricks the next settings load.
    try:
        Settings.from_rows(s.to_rows())
    except ValidationError as e:
        errs = e.errors()
        raise HTTPException(422, errs[0].get("msg", "invalid settings") if errs else "invalid settings")
    # When IPv6 is newly enabled, seed the Google IPv6 DNS upstreams and default the WAN
    # uplink to SLAAC (before the sync, so it builds the matching ICMPv6 auto rule).
    if s.ipv6_enabled and not was_ipv6:
        _ensure_google_ipv6_upstreams(store)
        _default_wan_slaac(store)
        _ensure_ducky_aaaa(store)
    store.save_settings(s)
    # Reconcile auto rules so IPv6 SLAAC/DHCPv6 client rules appear/disappear with the
    # protocol mode (settings is saved first so the sync reads the new mode).
    sync_auto_rules(store)
    GitStore().add_all()
    return _view(s)
