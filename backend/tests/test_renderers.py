"""Golden-file tests for the pure renderers."""

from izzy import config
from izzy.models import DhcpScope, Interface, NatMasq, PortForward, Rule, Settings
from izzy.renderers import render_dnsmasq, render_networkmanager, render_nft, render_sshd
from izzy.store import CsvStore


def _defaults() -> CsvStore:
    return CsvStore(config_dir=config.CONFIG_DEFAULTS_DIR)


def test_nft_golden_default_tree():
    s = _defaults()
    out = render_nft(s.load_rules(), s.load_interfaces(), s.load_settings(),
                     s.load_portforwards(), s.load_natmasq())
    expected = (
        "add table inet izzy\n"
        "delete table inet izzy\n"
        "table inet izzy {\n"
        "\tchain forward {\n"
        "\t\ttype filter hook forward priority 0; policy accept;\n"
        '\t\tiifname "ens3" meta nfproto ipv4 ct state established,related counter accept comment "r-0003"  # Allow established/related (return traffic)\n'
        '\t\tiifname "ens4" meta nfproto ipv4 counter accept comment "r-0002"  # Allow All\n'
        '\t\tcounter drop comment "r-0099"  # Default Deny\n'
        "\t}\n"
        "\n"
        "\tchain input {\n"
        "\t\ttype filter hook input priority 0; policy accept;\n"
        '\t\tiif "lo" accept\n'
        "\t\tct state established,related accept\n"
        '\t\tiifname "ens4" meta nfproto ipv4 counter accept comment "r-0005"  # Management (LAN to firewall)\n'
        '\t\tiifname "ens3" meta nfproto ipv4 meta l4proto icmp counter accept comment "r-0006"  # Allow ping to firewall\n'
        '\t\tiifname "ens3" meta nfproto ipv4 udp dport 68 counter accept comment "r-0007"  # DHCP client\n'
        '\t\tcounter drop comment "r-0099"  # Default Deny\n'
        "\t}\n"
        "\n"
        "\tchain postrouting {\n"
        "\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
        '\t\tmeta nfproto ipv4 oifname "ens3" ip saddr 10.0.0.0/24 counter masquerade comment "nat"\n'
        "\t}\n"
        "}\n"
    )
    assert out == expected


def test_nft_portforward_dnat_and_forward_accept():
    ifaces = [
        Interface(name="WAN", device="ens3", ipv4_address="dhcp"),
        Interface(name="LAN", device="ens4", ipv4_address="10.0.0.254/24"),
    ]
    rules = [Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)]
    pf = [PortForward(interface="WAN", protocol="tcp", external_port="8080",
                      internal_ip="10.0.0.5", internal_port="80")]
    out = render_nft(rules, ifaces, Settings(), pf)
    # DNAT in prerouting...
    assert "chain prerouting" in out
    assert 'iifname "ens3" meta nfproto ipv4 tcp dport 8080 dnat ip to 10.0.0.5:80' in out
    # ...plus a forward accept for the post-DNAT packet, so it survives the Default Deny.
    assert 'iifname "ens3" meta nfproto ipv4 ip daddr 10.0.0.5 tcp dport 80 counter accept comment "pf-fwd"' in out
    # No port forwards => no prerouting chain.
    assert "prerouting" not in render_nft(rules, ifaces, Settings(), [])


def test_nft_nat_masquerade_toggle():
    ifaces = [
        Interface(name="WAN", device="ens3", ipv4_address="dhcp"),
        Interface(name="LAN", device="ens4", ipv4_address="10.0.0.1/24"),
    ]
    rules = [Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)]
    nm = [NatMasq(network="10.0.0.0/24")]
    on = render_nft(rules, ifaces, Settings(nat_enabled=True), None, nm)
    assert "chain postrouting" in on
    assert 'meta nfproto ipv4 oifname "ens3" ip saddr 10.0.0.0/24 counter masquerade comment "nat"' in on
    # master toggle off -> no masquerade even with a listed network.
    off = render_nft(rules, ifaces, Settings(nat_enabled=False), None, nm)
    assert "postrouting" not in off
    # enabled but no networks listed -> nothing is masqueraded.
    none = render_nft(rules, ifaces, Settings(nat_enabled=True), None, [])
    assert "masquerade" not in none


def test_nft_complex_rule_tokens():
    ifaces = [Interface(name="LAN", device="ens4", ipv4_address="10.0.0.1/24")]
    rules = [
        Rule(id="r-1", interface="LAN", family="ipv4", action="drop",
             source="10.0.0.0/24", protocol="tcp", dest_port="22,80,443",
             state="new", log=True, description="block"),
        Rule(id="r-0099", interface="any", family="any", action="drop", locked=True,
             description="Default Deny"),
    ]
    out = render_nft(rules, ifaces, Settings())
    line = [ln for ln in out.splitlines() if 'comment "r-1"' in ln][0]
    assert 'iifname "ens4"' in line
    assert "meta nfproto ipv4" in line
    assert "ip saddr 10.0.0.0/24" in line
    assert "tcp dport { 22, 80, 443 }" in line
    assert "ct state new" in line
    assert 'log prefix "IZZY:r-1:"' in line
    # counter is emitted before the verdict (log sits between when enabled)
    assert "counter" in line and 'drop comment "r-1"' in line
    assert line.index("counter") < line.index("drop comment")


def test_nft_disabled_rules_omitted():
    ifaces = [Interface(name="LAN", device="ens4", ipv4_address="10.0.0.1/24")]
    rules = [
        Rule(id="r-1", interface="LAN", action="accept", enabled=False),
        Rule(id="r-0099", interface="any", family="any", action="drop", locked=True),
    ]
    out = render_nft(rules, ifaces, Settings())
    assert 'comment "r-1"' not in out


def test_dnsmasq_render():
    s = _defaults()
    out = render_dnsmasq(s.load_dhcp(), s.load_dns(), s.load_interfaces())
    assert "dhcp-range=set:lan0,10.0.0.100,10.0.0.200,12h" in out
    assert "dhcp-option=tag:lan0,option:router,10.0.0.254" in out
    assert "server=8.8.8.8" in out
    assert "address=/ducky.lab/10.0.0.5" in out
    assert "interface=ens4" in out


def test_dnsmasq_multi_dns():
    ifaces = [Interface(name="LAN", device="ens4", ipv4_address="10.0.0.1/24")]
    scope = DhcpScope(interface="LAN", range_start="10.0.0.100", range_end="10.0.0.200",
                      dns=" 8.8.8.8, 8.8.4.4 ")
    assert scope.dns == "8.8.8.8,8.8.4.4"  # whitespace normalized
    out = render_dnsmasq([scope], [], ifaces)
    assert "option:dns-server,8.8.8.8,8.8.4.4" in out


def test_sshd_listen_all_when_unset():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24")]
    out = render_sshd(Settings(ssh_listen=""), ifaces)
    assert not any(line.startswith("ListenAddress ") for line in out.splitlines())
    assert "listening on all interfaces" in out


def test_sshd_listen_static_interface():
    ifaces = [
        Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
        Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24"),
    ]
    out = render_sshd(Settings(ssh_listen="LAN"), ifaces)
    assert "ListenAddress 10.0.0.254" in out
    assert "ListenAddress 127.0.0.1" not in out


def test_sshd_listen_dhcp_uses_live_ip():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp")]
    out = render_sshd(Settings(ssh_listen="WAN"), ifaces, {"eth0": "203.0.113.7"})
    assert "ListenAddress 203.0.113.7" in out


def test_sshd_selected_but_unresolvable_binds_loopback():
    # DHCP interface selected but no live address yet -> loopback, never listen-all.
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp")]
    out = render_sshd(Settings(ssh_listen="WAN"), ifaces, {})
    assert "ListenAddress 127.0.0.1" in out


def test_networkmanager_render():
    s = _defaults()
    files = render_networkmanager(s.load_interfaces(), s.load_routes())
    assert "izzy-wan.nmconnection" in files
    assert "izzy-lan.nmconnection" in files
    wan = files["izzy-wan.nmconnection"]
    lan = files["izzy-lan.nmconnection"]
    # WAN is dhcp -> method=auto; LAN is a static CIDR -> method=manual.
    assert "method=auto" in wan
    assert "interface-name=ens3" in wan
    assert "id=izzy-wan" in wan
    assert "method=manual" in lan
    assert "address1=10.0.0.254/24" in lan
