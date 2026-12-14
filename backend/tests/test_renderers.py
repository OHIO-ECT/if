"""Golden-file tests for the pure renderers."""

from izzy import config
from izzy.models import DhcpScope, DnsEntry, Interface, NatMasq, Nptv6, PortForward, Route, Rule, Settings
from izzy.renderers import render_dnsmasq, render_jool, render_networkmanager, render_nft, render_sshd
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
        '\t\tiifname "eth0" meta nfproto ipv4 ct state established,related counter accept comment "r-0003"  # Allow established/related (return traffic)\n'
        '\t\tiifname "eth1" meta nfproto ipv4 counter accept comment "r-0002"  # Allow All\n'
        '\t\tcounter drop comment "r-0099"  # Default Deny\n'
        "\t}\n"
        "\n"
        "\tchain input {\n"
        "\t\ttype filter hook input priority 0; policy accept;\n"
        '\t\tiif "lo" accept\n'
        "\t\tct state established,related accept\n"
        '\t\tiifname "eth1" tcp dport 80 counter accept comment "r-0005"  # Anti-Lockout HTTP Rule (LAN to Firewall)\n'
        '\t\tiifname "eth0" meta nfproto ipv4 meta l4proto icmp counter accept comment "r-0006"  # Allow ping to firewall\n'
        '\t\tiifname "eth0" meta nfproto ipv4 udp dport 68 counter accept comment "r-0007"  # DHCP client\n'
        '\t\tiifname "eth1" meta nfproto ipv4 udp dport 67 counter accept comment "r-0008"  # DHCP server\n'
        '\t\tiifname "eth1" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 counter accept comment "r-0009"  # DNS server\n'
        '\t\tcounter drop comment "r-0099"  # Default Deny\n'
        "\t}\n"
        "\n"
        "\tchain postrouting {\n"
        "\t\ttype nat hook postrouting priority srcnat; policy accept;\n"
        '\t\tmeta nfproto ipv4 oifname "eth0" ip saddr 10.0.0.0/24 counter masquerade comment "nat"\n'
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


def test_nft_ipv6_masquerade():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
              Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    rules = [Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)]
    nm = [NatMasq(network="10.0.0.0/24"), NatMasq(network="2001:db8::/64")]
    # NAT66 renders only when its own master (ipv6_nat_enabled) is on.
    on = render_nft(rules, ifaces, Settings(nat_enabled=True, ipv6_nat_enabled=True, ipv6_enabled=True), None, nm)
    assert 'meta nfproto ipv4 oifname "eth0" ip saddr 10.0.0.0/24 counter masquerade comment "nat"' in on
    assert 'meta nfproto ipv6 oifname "eth0" ip6 saddr 2001:db8::/64 counter masquerade comment "nat6"' in on
    # v6 network is skipped when IPv6 is off; v4 still masquerades.
    off = render_nft(rules, ifaces, Settings(nat_enabled=True, ipv6_nat_enabled=True, ipv6_enabled=False), None, nm)
    assert "2001:db8::/64" not in off and "ip saddr 10.0.0.0/24" in off
    # NAT66 master off: the v6 network does not masquerade even with IPv6 in scope; v4 still does.
    no66 = render_nft(rules, ifaces, Settings(nat_enabled=True, ipv6_nat_enabled=False, ipv6_enabled=True), None, nm)
    assert "2001:db8::/64" not in no66 and "ip saddr 10.0.0.0/24" in no66


def test_nft_ipv6_portforward():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
              Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    rules = [Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)]
    pf = [PortForward(interface="WAN", protocol="tcp", external_port="8080",
                      internal_ip="2001:db8::5", internal_port="80")]
    on = render_nft(rules, ifaces, Settings(ipv6_enabled=True), pf)
    assert 'iifname "eth0" meta nfproto ipv6 tcp dport 8080 dnat ip6 to [2001:db8::5]:80 comment "pf"' in on
    assert 'iifname "eth0" meta nfproto ipv6 ip6 daddr 2001:db8::5 tcp dport 80 counter accept comment "pf-fwd"' in on
    # v6 forward is skipped entirely (no prerouting) when IPv6 is off.
    off = render_nft(rules, ifaces, Settings(ipv6_enabled=False), pf)
    assert "2001:db8::5" not in off and "prerouting" not in off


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


def test_nft_both_family_matches_v4_and_v6():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    deny = Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)
    # icmp + both -> dual l4proto set (ping and ping6), and NO nfproto filter.
    icmp = Rule(id="r-1", interface="LAN", family="both", action="accept", protocol="icmp")
    line = [l for l in render_nft([icmp, deny], ifaces, Settings(ipv6_enabled=True)).splitlines()
            if 'comment "r-1"' in l][0]
    assert "meta nfproto" not in line
    assert "meta l4proto { icmp, ipv6-icmp }" in line
    # tcp/22 + both -> one rule, both families, no nfproto.
    ssh = Rule(id="r-2", interface="LAN", family="both", action="accept",
               protocol="tcp", dest_port="22")
    line2 = [l for l in render_nft([ssh, deny], ifaces, Settings(ipv6_enabled=True)).splitlines()
             if 'comment "r-2"' in l][0]
    assert "meta nfproto" not in line2
    assert "tcp dport 22" in line2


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
    assert "interface=eth1" in out
    # bind-dynamic so dnsmasq survives starting before the LAN has its address (S9).
    assert "bind-dynamic" in out.splitlines()
    assert "bind-interfaces" not in out.splitlines()


def test_dnsmasq_ipv6_ra_slaac():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64", ipv6_ra=True)]
    out = render_dnsmasq([], [], ifaces, Settings(ipv6_enabled=True))
    # RA + a constructor SLAAC range, and dnsmasq listens on the interface.
    assert "enable-ra" in out
    assert "dhcp-range=::,constructor:eth1,ra-only" in out
    assert "interface=eth1" in out
    # No RA when IPv6 is off.
    assert "enable-ra" not in render_dnsmasq([], [], ifaces, Settings(ipv6_enabled=False))
    # No RA on a slaac/dhcp client (it has no prefix of its own to advertise).
    client = [Interface(name="WAN", device="eth0", ipv6_address="slaac", ipv6_ra=True)]
    assert "constructor" not in render_dnsmasq([], [], client, Settings(ipv6_enabled=True))


def test_dnsmasq_dhcpv6_pool():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64")]
    scope = DhcpScope(interface="LAN", range_start="10.0.0.100", range_end="10.0.0.200",
                      ipv6_range_start="2001:db8::100", ipv6_range_end="2001:db8::200")
    on = render_dnsmasq([scope], [], ifaces, Settings(ipv6_enabled=True))
    assert "dhcp-range=set:lan0,10.0.0.100,10.0.0.200,12h" in on   # v4 pool still there
    assert "dhcp-range=set:lan0,2001:db8::100,2001:db8::200,12h" in on  # stateful DHCPv6 pool (tagged)
    assert "enable-ra" in on                                        # DHCPv6 relies on RA
    # IPv6 off -> no v6 pool, no enable-ra.
    off = render_dnsmasq([scope], [], ifaces, Settings(ipv6_enabled=False))
    assert "2001:db8::100" not in off
    assert "enable-ra" not in off


def test_dnsmasq_ra_rdnss():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64", ipv6_ra=True,
                        ipv6_ra_dns="2001:db8::1,2001:db8::53")]
    out = render_dnsmasq([], [], ifaces, Settings(protocol_mode="both"))
    # the ra-only range is tagged and the RDNSS option is scoped to that tag
    assert "dhcp-range=set:ra-lan,::,constructor:eth1,ra-only" in out
    assert "dhcp-option=tag:ra-lan,option6:dns-server,[2001:db8::1],[2001:db8::53]" in out
    # without ra_dns the range stays untagged (plain ra-only), no per-iface RDNSS
    plain = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                       ipv6_address="2001:db8::1/64", ipv6_ra=True)]
    out2 = render_dnsmasq([], [], plain, Settings(protocol_mode="both"))
    assert "dhcp-range=::,constructor:eth1,ra-only" in out2
    assert "option6:dns-server" not in out2
    # validator: an IPv4 address in ipv6_ra_dns is rejected
    import pytest
    with pytest.raises(Exception):
        Interface(name="LAN", device="eth1", ipv6_ra_dns="8.8.8.8")


def test_dnsmasq_per_scope_ipv6_dns():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64")]
    scope = DhcpScope(interface="LAN", ipv6_range_start="2001:db8::100",
                      ipv6_range_end="2001:db8::200", ipv6_dns="2001:db8::1,2001:db8::53")
    out = render_dnsmasq([scope], [], ifaces, Settings(protocol_mode="both"))
    # the v6 pool is tagged and the per-scope DNS is advertised to that tag, bracketed
    assert "dhcp-option=tag:lan0,option6:dns-server,[2001:db8::1],[2001:db8::53]" in out
    # not emitted when IPv6 is out of scope
    assert "option6:dns-server" not in render_dnsmasq([scope], [], ifaces, Settings(protocol_mode="ipv4"))
    # validator: an IPv4 address in ipv6_dns is rejected
    import pytest
    with pytest.raises(Exception):
        DhcpScope(interface="LAN", ipv6_range_start="2001:db8::100",
                  ipv6_range_end="2001:db8::200", ipv6_dns="8.8.8.8")


def test_dnsmasq_ipv6_dns():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    dns = [
        DnsEntry(type="upstream", address="2001:4860:4860::8888"),
        DnsEntry(type="host", name="six.lab", address="2001:db8::5"),
    ]
    out = render_dnsmasq([], dns, ifaces, Settings(ipv6_enabled=True))
    assert "server=2001:4860:4860::8888" in out          # IPv6 upstream
    assert "address=/six.lab/2001:db8::5" in out          # AAAA host record


def test_dnsmasq_dns_record_types():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    dns = [
        DnsEntry(type="host", record="A", name="a.lab", address="10.0.0.5"),
        DnsEntry(type="host", record="AAAA", name="aaaa.lab", address="2001:db8::5"),
        DnsEntry(type="host", record="CNAME", name="www.lab", address="a.lab"),
        DnsEntry(type="host", record="MX", name="lab", address="mail.lab"),
        DnsEntry(type="host", record="TXT", name="lab", address="v=spf1 -all"),
        DnsEntry(type="host", record="PTR", name="5.0.0.10.in-addr.arpa", address="a.lab"),
    ]
    out = render_dnsmasq([], dns, ifaces, Settings(ipv6_enabled=True))
    assert "address=/a.lab/10.0.0.5" in out
    assert "address=/aaaa.lab/2001:db8::5" in out
    assert "cname=www.lab,a.lab" in out
    assert "mx-host=lab,mail.lab" in out
    assert "txt-record=lab,v=spf1 -all" in out
    assert "ptr-record=5.0.0.10.in-addr.arpa,a.lab" in out


def test_dnsmasq_client6_dns():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    dns = [DnsEntry(type="client6", address="2001:4860:4860::8888"),
           DnsEntry(type="client6", address="2606:4700:4700::1111")]
    on = render_dnsmasq([], dns, ifaces, Settings(ipv6_enabled=True))
    assert "dhcp-option=option6:dns-server,[2001:4860:4860::8888],[2606:4700:4700::1111]" in on
    # not advertised when IPv6 is off
    assert "option6:dns-server" not in render_dnsmasq([], dns, ifaces, Settings(ipv6_enabled=False))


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
    assert "interface-name=eth0" in wan
    assert "id=izzy-wan" in wan
    assert "method=manual" in lan
    assert "address1=10.0.0.254/24" in lan
    # IPv6 is off by default -> every link is method=ignore.
    assert "[ipv6]\nmethod=ignore" in wan
    assert "[ipv6]\nmethod=ignore" in lan


def test_networkmanager_ipv6_routes_in_ipv6_section():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64")]
    routes = [
        Route(destination="192.168.50.0/24", gateway="10.0.0.1", interface="LAN"),
        Route(destination="2001:db8:beef::/48", gateway="2001:db8::ff", interface="LAN"),
    ]
    out = render_networkmanager(ifaces, routes, Settings(ipv6_enabled=True))["izzy-lan.nmconnection"]
    v4_block, v6_block = out.split("[ipv6]")
    # The IPv4 route stays in the [ipv4] section; the IPv6 route lands in [ipv6].
    assert "route1=192.168.50.0/24,10.0.0.1" in v4_block
    assert "route1=192.168.50.0/24,10.0.0.1" not in v6_block
    assert "route1=2001:db8:beef::/48,2001:db8::ff" in v6_block
    # With IPv6 off, the v6 route is not emitted at all.
    off = render_networkmanager(ifaces, routes, Settings(ipv6_enabled=False))["izzy-lan.nmconnection"]
    assert "2001:db8:beef::/48" not in off


def test_networkmanager_ipv6_modes():
    ifaces = [
        Interface(name="WAN", device="eth0", ipv4_address="dhcp", ipv6_address="slaac"),
        Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                  ipv6_address="2001:db8::1/64", ipv6_gateway="2001:db8::ffff"),
        Interface(name="OPT1", device="eth2", ipv4_address="dhcp", ipv6_address="dhcp"),
    ]
    on = render_networkmanager(ifaces, [], Settings(ipv6_enabled=True))
    wan, lan, opt = on["izzy-wan.nmconnection"], on["izzy-lan.nmconnection"], on["izzy-opt1.nmconnection"]
    # slaac -> method=auto, static CIDR -> method=manual + address1 + gateway, dhcp -> method=dhcp.
    assert "[ipv6]\nmethod=auto" in wan
    assert "[ipv6]\nmethod=manual\naddress1=2001:db8::1/64\ngateway=2001:db8::ffff" in lan
    assert "[ipv6]\nmethod=dhcp" in opt
    # The ipv6_enabled gate: with IPv6 off, the same interfaces fall back to ignore.
    off = render_networkmanager(ifaces, [], Settings(ipv6_enabled=False))
    assert "[ipv6]\nmethod=ignore" in off["izzy-wan.nmconnection"]
    assert "address1=2001:db8::1/64" not in off["izzy-lan.nmconnection"]


def test_networkmanager_ipv6_pd():
    ifaces = [
        # WAN is a SLAAC uplink that also requests a /56 delegation (dhcp-pd-hint).
        Interface(name="WAN", device="eth0", ipv4_address="dhcp",
                  ipv6_address="slaac", ipv6_pd_hint="::/56"),
        # LAN is a PD downstream: NM method=shared carves a /64 and sends RAs.
        Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                  ipv6_address="pd"),
    ]
    on = render_networkmanager(ifaces, [], Settings(ipv6_enabled=True, ipv6_pd_enabled=True))
    wan, lan = on["izzy-wan.nmconnection"], on["izzy-lan.nmconnection"]
    # Uplink: method=auto plus the delegation-size hint.
    assert "[ipv6]\nmethod=auto\ndhcp-pd-hint=::/56" in wan
    # Downstream: method=shared (NM assigns the sub-prefix and sends RA).
    assert "[ipv6]\nmethod=shared" in lan
    # PD master off: the downstream is inert (method=ignore) and the uplink drops the hint.
    no_pd = render_networkmanager(ifaces, [], Settings(ipv6_enabled=True, ipv6_pd_enabled=False))
    assert "[ipv6]\nmethod=ignore" in no_pd["izzy-lan.nmconnection"]
    assert "dhcp-pd-hint" not in no_pd["izzy-wan.nmconnection"]
    # With IPv6 off both fall back to ignore and the hint disappears.
    off = render_networkmanager(ifaces, [], Settings(ipv6_enabled=False, ipv6_pd_enabled=True))
    assert "[ipv6]\nmethod=ignore" in off["izzy-wan.nmconnection"]
    assert "dhcp-pd-hint" not in off["izzy-wan.nmconnection"]
    assert "method=shared" not in off["izzy-lan.nmconnection"]


def test_nft_ipv6_only_tears_down_ipv4():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp", ipv6_address="slaac"),
              Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24", ipv6_address="2001:db8::1/64")]
    rules = [
        Rule(id="r-0002", interface="LAN", direction="through", family="ipv4", action="accept"),
        Rule(id="r-0005", interface="LAN", direction="to-firewall", family="both", action="accept",
             protocol="tcp", dest_port="80", locked=True),
        Rule(id="r-0099", interface="any", family="any", action="drop", locked=True),
    ]
    out = render_nft(rules, ifaces, Settings(protocol_mode="ipv6"))
    # IPv4-family rules are suppressed in IPv6-only mode...
    assert 'comment "r-0002"' not in out
    # ...but the structural anti-lockout survives: localhost, established/related, the
    # family=both web-management rule (renders with no nfproto), and the Default Deny.
    assert 'iif "lo" accept' in out
    assert "ct state established,related accept" in out
    assert 'tcp dport 80 counter accept comment "r-0005"' in out
    assert 'comment "r-0099"' in out
    # back in dual-stack mode the v4 rule renders again (non-destructive).
    assert 'comment "r-0002"' in render_nft(rules, ifaces, Settings(protocol_mode="both"))


def test_networkmanager_ipv6_only_disables_ipv4():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64")]
    out = render_networkmanager(ifaces, [], Settings(protocol_mode="ipv6"))["izzy-lan.nmconnection"]
    assert "[ipv4]\nmethod=disabled" in out          # IPv4 torn down
    assert "address1=10.0.0.254/24" not in out
    assert "[ipv6]\nmethod=manual\naddress1=2001:db8::1/64" in out  # v6 still configured
    # dual-stack keeps IPv4.
    both = render_networkmanager(ifaces, [], Settings(protocol_mode="both"))["izzy-lan.nmconnection"]
    assert "method=manual\naddress1=10.0.0.254/24" in both


def test_dnsmasq_ipv6_only_drops_v4_dns():
    dns = [
        DnsEntry(type="upstream", address="8.8.8.8"),
        DnsEntry(type="upstream", address="2001:4860:4860::8888"),
        DnsEntry(type="host", record="A", name="ducky.lab", address="10.0.0.5"),
        DnsEntry(type="host", record="AAAA", name="ducky.lab", address="2001:db8::5"),
        DnsEntry(type="host", record="CNAME", name="www.lab", address="ducky.lab"),
    ]
    out = render_dnsmasq([], dns, [], Settings(protocol_mode="ipv6"))
    assert "server=8.8.8.8" not in out                   # v4 upstream dropped
    assert "server=2001:4860:4860::8888" in out          # v6 upstream kept
    assert "address=/ducky.lab/10.0.0.5" not in out      # A record dropped
    assert "address=/ducky.lab/2001:db8::5" in out       # AAAA kept
    assert "cname=www.lab,ducky.lab" in out              # neutral record kept
    # dual-stack keeps both families.
    both = render_dnsmasq([], dns, [], Settings(protocol_mode="both"))
    assert "server=8.8.8.8" in both and "address=/ducky.lab/10.0.0.5" in both


def test_dnsmasq_ipv6_only_no_v4_dhcp():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="2001:db8::1/64")]
    scope = DhcpScope(interface="LAN", range_start="10.0.0.100", range_end="10.0.0.200",
                      gateway="10.0.0.254", ipv6_range_start="2001:db8::100", ipv6_range_end="2001:db8::200")
    out = render_dnsmasq([scope], [], ifaces, Settings(protocol_mode="ipv6"))
    assert "10.0.0.100" not in out                    # no v4 pool
    assert "dhcp-range=set:lan0,2001:db8::100,2001:db8::200,12h" in out  # v6 pool still served


def test_nft_nptv6():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
              Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    deny = Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)
    npt = [Nptv6(internal_prefix="fd00:1:2::/48", external_prefix="2001:db8:a::/48", interface="WAN")]
    on = render_nft([deny], ifaces, Settings(protocol_mode="both"), None, None, npt)
    # outbound snat, inbound dnat (both NETMAP-style prefix), and the inbound forward-accept
    assert 'oifname "eth0" ip6 saddr fd00:1:2::/48 snat ip6 prefix to 2001:db8:a::/48 comment "nptv6"' in on
    assert 'iifname "eth0" ip6 daddr 2001:db8:a::/48 dnat ip6 prefix to fd00:1:2::/48 comment "nptv6"' in on
    assert 'iifname "eth0" ip6 daddr fd00:1:2::/48 counter accept comment "nptv6-fwd"' in on
    # nothing renders when IPv6 is out of scope
    assert "nptv6" not in render_nft([deny], ifaces, Settings(protocol_mode="ipv4"), None, None, npt)


def test_nptv6_validation():
    import pytest
    Nptv6(internal_prefix="fd00:1:2::/48", external_prefix="2001:db8:a::/48")  # equal length -> ok
    with pytest.raises(Exception):  # unequal lengths are not a 1:1 map
        Nptv6(internal_prefix="fd00:1:2::/48", external_prefix="2001:db8:a::/64")
    with pytest.raises(Exception):  # IPv4 is not NPTv6
        Nptv6(internal_prefix="10.0.0.0/24", external_prefix="10.1.0.0/24")


def test_dnsmasq_relay():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24")]
    relay = DhcpScope(interface="LAN", mode="relay", relay_server="192.0.2.50")
    out = render_dnsmasq([relay], [], ifaces, Settings())
    # relay forwards from the interface's static IP to the upstream; no pool is served
    assert "dhcp-relay=10.0.0.254,192.0.2.50" in out
    assert "dhcp-range" not in out
    # a v6 relay uses the interface's static v6 host, only when IPv6 is in scope
    ifaces6 = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                         ipv6_address="2001:db8::1/64")]
    relay6 = DhcpScope(interface="LAN", mode="relay", relay_server="2001:db8:99::50")
    assert "dhcp-relay=2001:db8::1,2001:db8:99::50" in render_dnsmasq([relay6], [], ifaces6, Settings(protocol_mode="both"))
    assert "dhcp-relay" not in render_dnsmasq([relay6], [], ifaces6, Settings(protocol_mode="ipv4"))


def test_dhcpscope_relay_validation():
    import pytest
    DhcpScope(interface="LAN", mode="relay", relay_server="192.0.2.50")  # ok
    with pytest.raises(Exception):  # relay needs an upstream server
        DhcpScope(interface="LAN", mode="relay")
    with pytest.raises(Exception):  # relay + pool is contradictory
        DhcpScope(interface="LAN", mode="relay", relay_server="192.0.2.50",
                  range_start="10.0.0.100", range_end="10.0.0.200")


def test_jool_nat64_config():
    import json as _json
    # default prefix (64:ff9b::/96) + WAN ip as pool4
    cfg = _json.loads(render_jool(Settings(nat64_enabled=True), "203.0.113.10"))
    assert cfg["framework"] == "netfilter"
    assert cfg["global"]["pool6"] == "64:ff9b::/96"
    assert {p["protocol"] for p in cfg["pool4"]} == {"TCP", "UDP", "ICMP"}
    assert all(p["prefix"] == "203.0.113.10/32" for p in cfg["pool4"])
    # an explicit pool4 wins over the WAN ip
    cfg2 = _json.loads(render_jool(Settings(nat64_enabled=True, nat64_pool4="198.51.100.7"), "203.0.113.10"))
    assert all(p["prefix"] == "198.51.100.7/32" for p in cfg2["pool4"])
    # off -> empty; on but no v4 source resolvable -> empty
    assert render_jool(Settings(nat64_enabled=False), "203.0.113.10") == ""
    assert render_jool(Settings(nat64_enabled=True), None) == ""


def test_nft_nat64_forward_accept():
    ifaces = [Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
              Interface(name="LAN", device="eth1", ipv4_address="10.0.0.1/24")]
    deny = Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)
    on = render_nft([deny], ifaces, Settings(protocol_mode="both", nat64_enabled=True))
    assert 'ip6 daddr 64:ff9b::/96 counter accept comment "nat64"' in on
    # gone when NAT64 is off, and when IPv6 is out of scope
    assert "nat64" not in render_nft([deny], ifaces, Settings(protocol_mode="both", nat64_enabled=False))
    assert "nat64" not in render_nft([deny], ifaces, Settings(protocol_mode="ipv4", nat64_enabled=True))


def test_dnsmasq_nat64_advertises_dns64():
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24")]
    on = render_dnsmasq([], [], ifaces, Settings(protocol_mode="both", nat64_enabled=True))
    assert "dhcp-option=option6:dns-server,[2001:4860:4860::6464]" in on
    # not advertised when NAT64 off, or when IPv6 is out of scope
    assert "2001:4860:4860::6464" not in render_dnsmasq([], [], ifaces, Settings(protocol_mode="both", nat64_enabled=False))
    assert "option6:dns-server" not in render_dnsmasq([], [], ifaces, Settings(protocol_mode="ipv4", nat64_enabled=True))


def test_settings_nat64_roundtrip_and_validation():
    import pytest
    s = Settings(nat64_enabled=True, nat64_pool4="203.0.113.10")
    back = Settings.from_rows(s.to_rows())
    assert back.nat64_enabled and back.nat64_prefix == "64:ff9b::/96" and back.nat64_pool4 == "203.0.113.10"
    # a non-Jool prefix length and a non-IPv4 pool4 are rejected
    with pytest.raises(Exception):
        Settings(nat64_prefix="2001:db8::/100")
    with pytest.raises(Exception):
        Settings(nat64_pool4="not-an-ip")


def test_dnsmasq_pd_downstream_no_double_ra():
    # A 'pd' downstream gets its RA from NetworkManager (method=shared); dnsmasq must
    # not also emit a constructor RA for it, even if ipv6_ra happens to be set.
    ifaces = [Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24",
                        ipv6_address="pd", ipv6_ra=True)]
    out = render_dnsmasq([], [], ifaces, Settings(ipv6_enabled=True))
    assert "constructor:eth1" not in out
