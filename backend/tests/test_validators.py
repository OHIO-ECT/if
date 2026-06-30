"""Validation tests - the teaching errors a student should see."""

import pytest

from izzy.models import (
    ConfigValidationError,
    Interface,
    Route,
    Rule,
    Settings,
    validate_ruleset,
)


def _ifaces():
    return [Interface(name="LAN", device="ens4", ipv4_address="10.0.0.1/24")]


def _deny():
    return Rule(id="r-0099", interface="any", family="any", action="drop", locked=True)


def test_ipv6_address_in_ipv4_rule_rejected():
    with pytest.raises(ValueError, match="family=ipv4"):
        Rule(id="r-1", interface="LAN", family="ipv4", action="accept", source="2001:db8::1")


def test_dest_port_without_tcp_udp_rejected():
    with pytest.raises(ValueError, match="dest_port"):
        Rule(id="r-1", interface="LAN", action="accept", protocol="icmp", dest_port="80")


def test_accept_any_interface_rejected():
    with pytest.raises(ValueError, match="reserved for deny"):
        Rule(id="r-1", interface="any", family="any", action="accept")


def test_unknown_interface_rejected():
    rules = [Rule(id="r-1", interface="DMZ", action="accept"), _deny()]
    with pytest.raises(ConfigValidationError, match="not defined in interfaces.csv"):
        validate_ruleset(rules, _ifaces(), Settings())


def test_ipv6_rule_rejected_when_mode_off():
    rules = [Rule(id="r-1", interface="LAN", family="ipv6", action="accept"), _deny()]
    with pytest.raises(ConfigValidationError, match="IPv6 mode is off"):
        validate_ruleset(rules, _ifaces(), Settings(ipv6_enabled=False))


def test_ipv6_rule_allowed_when_mode_on():
    rules = [Rule(id="r-1", interface="LAN", family="ipv6", action="accept"), _deny()]
    validate_ruleset(rules, _ifaces(), Settings(ipv6_enabled=True))  # no raise


def test_locked_both_rule_allowed_when_ipv6_off():
    # The locked anti-lockout management rule ships family=both so v6 management survives an
    # IPv4 teardown (U14). It is exempt from the "both needs IPv6 on" gate - it renders with
    # no nfproto, so it still matches v4 while IPv6 is off. A NON-locked both rule still fails.
    mgmt = Rule(id="r-0005", interface="LAN", direction="to-firewall", family="both",
                action="accept", protocol="tcp", dest_port="80", locked=True)
    validate_ruleset([mgmt, _deny()], _ifaces(), Settings(protocol_mode="ipv4"))  # no raise
    student = Rule(id="r-0050", interface="LAN", direction="through", family="both", action="accept")
    with pytest.raises(ConfigValidationError, match="IPv6 mode is off"):
        validate_ruleset([student, _deny()], _ifaces(), Settings(protocol_mode="ipv4"))


def test_interface_ipv6_modes_accepted():
    # The keywords, a static CIDR, and empty are all valid ipv6_address values.
    for v6 in ("", "slaac", "dhcp", "2001:db8::1/64"):
        Interface(name="LAN", device="eth1", ipv6_address=v6)
    Interface(name="LAN", device="eth1", ipv6_address="2001:db8::1/64",
              ipv6_gateway="2001:db8::ffff")


def test_interface_ipv4_in_ipv6_field_rejected():
    with pytest.raises(ValueError, match="must be an IPv6"):
        Interface(name="LAN", device="eth1", ipv6_address="10.0.0.1/24")


def test_interface_ipv4_ipv6_gateway_rejected():
    with pytest.raises(ValueError, match="must be an IPv6"):
        Interface(name="LAN", device="eth1", ipv6_address="2001:db8::1/64",
                  ipv6_gateway="10.0.0.1")


def test_route_v6_dest_v4_gateway_rejected():
    with pytest.raises(ValueError, match="same IP family"):
        Route(destination="2001:db8::/48", gateway="10.0.0.1")


def test_route_same_family_accepted():
    Route(destination="192.168.0.0/24", gateway="10.0.0.1")     # both v4
    Route(destination="2001:db8::/48", gateway="2001:db8::ff")  # both v6


def test_dhcp_scope_needs_a_range():
    from izzy.models import DhcpScope
    with pytest.raises(ValueError, match="at least an IPv4 or an IPv6 range"):
        DhcpScope(interface="LAN")


def test_dhcp_ipv6_only_scope_ok():
    from izzy.models import DhcpScope
    DhcpScope(interface="LAN", ipv6_range_start="2001:db8::100", ipv6_range_end="2001:db8::200")


def test_dhcp_partial_range_rejected():
    from izzy.models import DhcpScope
    with pytest.raises(ValueError, match="both a start and an end"):
        DhcpScope(interface="LAN", range_start="10.0.0.100")


def test_dns_a_record_needs_ipv4():
    from izzy.models import DnsEntry
    with pytest.raises(ValueError, match="IPv4"):
        DnsEntry(type="host", record="A", name="x.lab", address="2001:db8::5")


def test_dns_aaaa_record_needs_ipv6():
    from izzy.models import DnsEntry
    with pytest.raises(ValueError, match="IPv6"):
        DnsEntry(type="host", record="AAAA", name="x.lab", address="10.0.0.5")


def test_dns_cname_needs_a_value():
    from izzy.models import DnsEntry
    with pytest.raises(ValueError, match="needs a value"):
        DnsEntry(type="host", record="CNAME", name="x.lab", address="")
    DnsEntry(type="host", record="CNAME", name="x.lab", address="target.lab")  # ok


def test_dns_client6_needs_ipv6():
    from izzy.models import DnsEntry
    with pytest.raises(ValueError, match="must be an IPv6"):
        DnsEntry(type="client6", address="8.8.8.8")


def test_portforward_source_family_must_match_internal_ip():
    from izzy.models import PortForward
    with pytest.raises(ValueError, match="same IP family"):
        PortForward(interface="WAN", external_port="80", internal_ip="2001:db8::5",
                    source="10.0.0.0/24")
    PortForward(interface="WAN", external_port="80", internal_ip="2001:db8::5",
                source="2001:db8::/48")  # ok


def test_both_family_rejects_address():
    with pytest.raises(ValueError, match="single-family address"):
        Rule(id="r-1", interface="LAN", family="both", action="accept", source="10.0.0.0/24")


def test_both_family_gated_on_ipv6():
    rules = [Rule(id="r-1", interface="LAN", family="both", action="accept", protocol="icmp"), _deny()]
    with pytest.raises(ConfigValidationError, match="IPv6 mode is off"):
        validate_ruleset(rules, _ifaces(), Settings(ipv6_enabled=False))
    validate_ruleset(rules, _ifaces(), Settings(ipv6_enabled=True))  # no raise when on


def test_deny_must_be_last():
    rules = [_deny(), Rule(id="r-1", interface="LAN", action="accept")]
    with pytest.raises(ConfigValidationError, match="must be the very last"):
        validate_ruleset(rules, _ifaces(), Settings())


def test_exactly_one_locked_deny():
    rules = [Rule(id="r-1", interface="LAN", action="accept")]
    with pytest.raises(ConfigValidationError, match="exactly one locked Default Deny"):
        validate_ruleset(rules, _ifaces(), Settings())
