"""Auto-generated rules synced from interface + protocol configuration."""

import shutil

from izzy import config
from izzy.autorules import sync_auto_rules
from izzy.models import DhcpScope
from izzy.store import CsvStore


def _store(tmp_path):
    d = tmp_path / "config"
    d.mkdir()
    for f in config.CONFIG_DEFAULTS_DIR.iterdir():
        if f.is_file():
            shutil.copy2(f, d / f.name)
    s = CsvStore(config_dir=d)
    s.reset_hwm()
    return s


def _auto(store):
    return [r for r in store.load_rules() if r.auto]


def _set_iface(store, name, **updates):
    store.save_interfaces([
        i.model_copy(update=updates) if i.name == name else i for i in store.load_interfaces()
    ])


def test_default_dhcp_client_is_auto(tmp_path):
    auto = _auto(_store(tmp_path))
    assert any(r.interface == "WAN" and r.protocol == "udp" and r.dest_port == "68" for r in auto)


def test_shipped_defaults_carry_every_auto_rule(tmp_path):
    # A fresh box renders straight from the shipped tree; the sync only runs on an
    # Interfaces / DHCP / Settings save. An auto rule missing from the defaults is
    # therefore missing on a new node: the LAN DHCP (udp/67) and DNS (53) server rules
    # were, so the Default Deny dropped LAN DHCP/DNS until that first save (F12).
    assert sync_auto_rules(_store(tmp_path)) is False


def test_sync_is_idempotent_after_materialize(tmp_path):
    s = _store(tmp_path)
    sync_auto_rules(s)  # materialize (a no-op on the shipped defaults)
    before = [r.id for r in s.load_rules()]
    assert sync_auto_rules(s) is False  # second pass: nothing changes
    assert [r.id for r in s.load_rules()] == before


def test_lan_dhcp_scope_creates_server_rules(tmp_path):
    s = _store(tmp_path)
    sync_auto_rules(s)
    auto = _auto(s)
    # LAN has a v4 DHCP scope -> the box serves DHCP (udp/67) + DNS (tcp_udp/53) there
    assert any(r.interface == "LAN" and r.protocol == "udp" and r.dest_port == "67" for r in auto)
    assert any(r.interface == "LAN" and r.protocol == "tcp_udp" and r.dest_port == "53" for r in auto)


def test_ipv6_makes_dns_server_rule_both_family(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.protocol_mode = "both"; s.save_settings(st)
    sync_auto_rules(s)
    dns = [r for r in _auto(s) if r.protocol == "tcp_udp" and r.dest_port == "53"]
    assert dns and all(r.family == "both" for r in dns)


def test_ssh_creates_server_rule_on_listen_interfaces(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.ssh_enabled = True; st.ssh_listen = "LAN"; s.save_settings(st)
    sync_auto_rules(s)
    ssh = [r for r in _auto(s) if r.protocol == "tcp" and r.dest_port == "22"]
    assert ssh and all(r.interface == "LAN" for r in ssh)
    # disabling SSH removes them
    st = s.load_settings(); st.ssh_enabled = False; s.save_settings(st)
    sync_auto_rules(s)
    assert not [r for r in _auto(s) if r.protocol == "tcp" and r.dest_port == "22"]


def test_ssh_listen_empty_covers_every_interface(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.ssh_enabled = True; st.ssh_listen = ""; s.save_settings(st)
    sync_auto_rules(s)
    ssh_ifaces = {r.interface for r in _auto(s) if r.protocol == "tcp" and r.dest_port == "22"}
    assert ssh_ifaces == {i.name for i in s.load_interfaces() if i.enabled}


def test_static_wan_drops_dhcp_client(tmp_path):
    s = _store(tmp_path)
    _set_iface(s, "WAN", ipv4_address="203.0.113.2/24")
    sync_auto_rules(s)
    assert not any(r.protocol == "udp" and r.dest_port == "68" for r in _auto(s))


def test_slaac_dhcpv6_create_and_remove_ipv6_auto_rules(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.protocol_mode = "both"; s.save_settings(st)
    _set_iface(s, "LAN", ipv6_address="dhcp")  # DHCPv6 client
    sync_auto_rules(s)
    auto = _auto(s)
    assert any(r.interface == "LAN" and r.family == "ipv6" and r.protocol == "udp"
               and r.dest_port == "546" for r in auto)            # DHCPv6 client
    assert any(r.interface == "LAN" and r.family == "ipv6" and r.protocol == "icmp" for r in auto)  # ND/RA
    # turning IPv6 off removes the v6 auto rules (so apply does not hit the family gate)
    st = s.load_settings(); st.protocol_mode = "ipv4"; s.save_settings(st)
    sync_auto_rules(s)
    assert not any(r.family == "ipv6" for r in _auto(s))


def test_pd_creates_uplink_client_and_downstream_server_rules(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.protocol_mode = "both"; st.ipv6_pd_enabled = True; s.save_settings(st)
    _set_iface(s, "WAN", ipv6_address="slaac")  # SLAAC uplink (will request the PD)
    _set_iface(s, "LAN", ipv6_address="pd")      # PD downstream
    sync_auto_rules(s)
    auto = _auto(s)
    # The SLAAC uplink runs a DHCPv6 client (IA_PD) -> udp/546 on WAN.
    assert any(r.interface == "WAN" and r.family == "ipv6" and r.protocol == "udp"
               and r.dest_port == "546" for r in auto)
    # The PD downstream serves RA (ICMPv6) + DHCPv6 (udp/547) on LAN.
    assert any(r.interface == "LAN" and r.family == "ipv6" and r.protocol == "icmp" for r in auto)
    assert any(r.interface == "LAN" and r.family == "ipv6" and r.protocol == "udp"
               and r.dest_port == "547" for r in auto)
    # Drop PD on the downstream -> the uplink no longer needs the DHCPv6 client hole.
    _set_iface(s, "LAN", ipv6_address="")
    sync_auto_rules(s)
    assert not any(r.interface == "WAN" and r.dest_port == "546" for r in _auto(s))


def test_pd_master_off_suppresses_pd_auto_rules(tmp_path):
    s = _store(tmp_path)
    st = s.load_settings(); st.protocol_mode = "both"; st.ipv6_pd_enabled = False; s.save_settings(st)
    _set_iface(s, "WAN", ipv6_address="slaac")
    _set_iface(s, "LAN", ipv6_address="pd")  # pd mode set, but the PD master is off
    sync_auto_rules(s)
    auto = _auto(s)
    # No DHCPv6 server (547) on the downstream and no DHCPv6 client (546) on the uplink.
    assert not any(r.dest_port == "547" for r in auto)
    assert not any(r.interface == "WAN" and r.dest_port == "546" for r in auto)


def test_dhcp_relay_creates_relay_auto_rule(tmp_path):
    s = _store(tmp_path)
    # Turn LAN's scope into a v4 relay; LAN has a static IP in the defaults.
    s.save_dhcp([DhcpScope(interface="LAN", mode="relay", relay_server="192.0.2.50")])
    sync_auto_rules(s)
    relay = [r for r in _auto(s) if r.protocol == "udp" and r.dest_port == "67"]
    assert relay and all(r.interface == "LAN" for r in relay)  # relay listens on udp/67


def test_sync_preserves_disabled_state(tmp_path):
    s = _store(tmp_path)
    sync_auto_rules(s)  # materialize
    # disable the DHCP-client auto rule
    s.save_rules([r.model_copy(update={"enabled": False})
                  if r.auto and r.protocol == "udp" and r.dest_port == "68" else r
                  for r in s.load_rules()])
    sync_auto_rules(s)  # WAN still DHCP -> rule kept; the disabled state is preserved
    client = [r for r in _auto(s) if r.protocol == "udp" and r.dest_port == "68"]
    assert client and all(not r.enabled for r in client)
