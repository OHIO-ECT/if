"""Validation tests - the teaching errors a student should see."""

import pytest

from izzy.models import (
    ConfigValidationError,
    Interface,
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


def test_deny_must_be_last():
    rules = [_deny(), Rule(id="r-1", interface="LAN", action="accept")]
    with pytest.raises(ConfigValidationError, match="must be the very last"):
        validate_ruleset(rules, _ifaces(), Settings())


def test_exactly_one_locked_deny():
    rules = [Rule(id="r-1", interface="LAN", action="accept")]
    with pytest.raises(ConfigValidationError, match="exactly one locked Default Deny"):
        validate_ruleset(rules, _ifaces(), Settings())
