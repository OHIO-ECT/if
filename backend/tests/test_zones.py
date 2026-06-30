"""F8 zone-based firewall lens: converter unit tests + zones API integration tests.

The lens never renders; it only re-presents and writes through rules.csv. So the tests
prove (a) the rules<->zones mapping is right, (b) adding a zone policy expands to real
rules, and (c) the round-trip is lossless (every rule shows up as exactly one policy)."""

import base64

import pytest
from fastapi.testclient import TestClient

from izzy.main import app
from izzy.models import Interface, Rule, Zone, ConfigValidationError, validate_zones
from izzy.zones import (
    ZoneMap,
    build_matrix,
    default_zone_assignment,
    expand_policy_to_rules,
)

AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:admin").decode()}


# --------------------------------------------------------------------------- #
# converter unit tests (no client)
# --------------------------------------------------------------------------- #
def _ifaces():
    return [
        Interface(name="WAN", device="eth0", ipv4_address="dhcp"),
        Interface(name="LAN", device="eth1", ipv4_address="10.0.0.254/24"),
        Interface(name="OPT1", device="eth2", ipv4_address="192.168.5.1/24"),
    ]


def test_zonemap_from_to_and_self_zones():
    ifaces = _ifaces()
    zones = [Zone(name="trust", interfaces="LAN,OPT1")]  # WAN left unassigned -> self-zone
    zmap = ZoneMap(zones, ifaces)
    # WAN is unassigned, so it is its own zone named "WAN".
    assert zmap.unzoned == ["WAN"]
    assert zmap.from_zone(Rule(id="r-1", interface="LAN", action="accept")) == "trust"
    assert zmap.from_zone(Rule(id="r-2", interface="WAN", action="accept")) == "WAN"
    assert zmap.from_zone(Rule(id="r-3", interface="any", action="drop", family="any")) == "any"
    # to-firewall -> firewall zone
    assert zmap.to_zone(Rule(id="r-4", interface="LAN", direction="to-firewall", action="accept")) == "firewall"
    # blank destination -> any
    assert zmap.to_zone(Rule(id="r-5", interface="LAN", action="accept")) == "any"
    # destination inside trust's subnet -> trust
    r = Rule(id="r-6", interface="WAN", action="accept", destination="10.0.0.0/24")
    assert zmap.to_zone(r) == "trust"
    # a host inside the subnet still maps (containment)
    r2 = Rule(id="r-7", interface="WAN", action="accept", destination="192.168.5.10/32")
    assert zmap.to_zone(r2) == "trust"


def test_build_matrix_buckets_every_rule_losslessly():
    ifaces = _ifaces()
    zones = [Zone(name="untrust", interfaces="WAN"), Zone(name="trust", interfaces="LAN,OPT1")]
    rules = [
        Rule(id="r-1", interface="LAN", action="accept", description="lan out"),
        Rule(id="r-2", interface="WAN", direction="to-firewall", action="accept", protocol="icmp"),
        Rule(id="r-99", interface="any", family="any", action="drop", locked=True, description="Default Deny"),
    ]
    m = build_matrix(rules, zones, ifaces)
    # Every rule appears exactly once as a policy (nothing dropped, nothing duplicated).
    assert len(m["policies"]) == len(rules)
    assert {p["id"] for p in m["policies"]} == {"r-1", "r-2", "r-99"}
    rows, cols = m["row_zones"], m["col_zones"]
    assert "untrust" in rows and "trust" in rows and rows[-1] == "any"
    assert cols[-2:] == ["firewall", "any"]


def test_default_zone_assignment():
    zones = default_zone_assignment(_ifaces())
    by = {z.name: z.members() for z in zones}
    assert by["untrust"] == ["WAN"]
    assert by["trust"] == ["LAN", "OPT1"]


def test_expand_policy_one_rule_per_member():
    ifaces = _ifaces()
    zmap = ZoneMap([Zone(name="trust", interfaces="LAN,OPT1")], ifaces)
    # trust -> firewall, tcp/22: a rule per member interface, direction to-firewall.
    out = expand_policy_to_rules(
        from_zone="trust", to_zone="firewall", action="accept",
        family="ipv4", protocol="tcp", dest_port="22", zmap=zmap)
    assert [p["interface"] for p in out] == ["LAN", "OPT1"]
    assert all(p["direction"] == "to-firewall" and p["destination"] == "" for p in out)


def test_expand_policy_targets_to_zone_subnet():
    ifaces = _ifaces()
    zmap = ZoneMap([Zone(name="untrust", interfaces="WAN"), Zone(name="trust", interfaces="LAN")], ifaces)
    out = expand_policy_to_rules(
        from_zone="untrust", to_zone="trust", action="accept",
        family="ipv4", protocol="tcp", dest_port="80", zmap=zmap)
    # untrust has one member (WAN); to-zone trust has the 10.0.0.0/24 subnet as destination.
    assert len(out) == 1
    assert out[0]["interface"] == "WAN"
    assert out[0]["destination"] == "10.0.0.254/24"
    assert out[0]["direction"] == "through"


def test_expand_policy_rejects_any_source():
    zmap = ZoneMap([Zone(name="trust", interfaces="LAN")], _ifaces())
    with pytest.raises(ValueError):
        expand_policy_to_rules(from_zone="any", to_zone="trust", action="accept", zmap=zmap)


def test_validate_zones():
    ifaces = _ifaces()
    validate_zones([Zone(name="trust", interfaces="LAN,OPT1")], ifaces)  # ok
    with pytest.raises(ConfigValidationError):  # unknown interface
        validate_zones([Zone(name="trust", interfaces="NOPE")], ifaces)
    with pytest.raises(ConfigValidationError):  # interface in two zones
        validate_zones([Zone(name="a", interfaces="LAN"), Zone(name="b", interfaces="LAN")], ifaces)


def test_reserved_zone_name_rejected():
    with pytest.raises(ValueError):
        Zone(name="firewall", interfaces="LAN")
    with pytest.raises(ValueError):
        Zone(name="any", interfaces="LAN")


# --------------------------------------------------------------------------- #
# zones API integration tests
# --------------------------------------------------------------------------- #
@pytest.fixture
def client():
    with TestClient(app) as c:
        c.post("/api/v1/config/reset", headers=AUTH)
        yield c


def test_default_matrix(client):
    m = client.get("/api/v1/zones", headers=AUTH).json()
    names = {z["name"] for z in m["zones"]}
    assert names == {"untrust", "trust"}
    # The default LAN anti-lockout HTTP rule (r-0005) is a trust -> firewall policy.
    pol = [p for p in m["policies"] if p["id"] == "r-0005"][0]
    assert pol["from_zone"] == "trust" and pol["to_zone"] == "firewall"
    # Default Deny is any -> any.
    deny = [p for p in m["policies"] if p["id"] == "r-0099"][0]
    assert deny["from_zone"] == "any" and deny["to_zone"] == "any"


def test_add_policy_creates_rule(client):
    before = len(client.get("/api/v1/rules", headers=AUTH).json())
    r = client.post("/api/v1/zones/policy", headers=AUTH, json={
        "from_zone": "trust", "to_zone": "firewall", "action": "accept",
        "protocol": "tcp", "dest_port": "22", "description": "SSH from trust"})
    assert r.status_code == 201, r.text
    created = r.json()["created"]
    assert len(created) == 1  # trust has one member (LAN) -> one rule
    rules = client.get("/api/v1/rules", headers=AUTH).json()
    assert len(rules) == before + 1
    new = [x for x in rules if x["id"] == created[0]][0]
    assert new["interface"] == "LAN" and new["direction"] == "to-firewall"
    assert new["protocol"] == "tcp" and new["dest_port"] == "22"
    # The rule sits above the Default Deny.
    assert rules[-1]["id"] == "r-0099"
    # And it now shows as a trust -> firewall policy in the matrix.
    m = client.get("/api/v1/zones", headers=AUTH).json()
    assert any(p["id"] == created[0] and p["from_zone"] == "trust" and p["to_zone"] == "firewall"
               for p in m["policies"])


def test_zone_crud_and_sync(client):
    # Delete trust, then re-create it; rules are untouched throughout.
    rules_before = client.get("/api/v1/rules", headers=AUTH).json()
    assert client.delete("/api/v1/zones/trust", headers=AUTH).status_code == 200
    m = client.get("/api/v1/zones", headers=AUTH).json()
    assert "trust" not in {z["name"] for z in m["zones"]}
    # LAN is now an unassigned self-zone.
    assert "LAN" in {z["name"] for z in m["self_zones"]}
    # Re-create and sync back to defaults.
    assert client.post("/api/v1/zones", headers=AUTH, json={
        "name": "trust", "interfaces": ["LAN"]}).status_code == 201
    s = client.post("/api/v1/zones/sync", headers=AUTH).json()
    assert {z["name"] for z in s["zones"]} == {"untrust", "trust"}
    # Rules never changed (zone edits are pure relabeling).
    assert client.get("/api/v1/rules", headers=AUTH).json() == rules_before


def test_zone_overlap_rejected(client):
    # WAN already belongs to untrust; a second zone claiming it must 422.
    r = client.post("/api/v1/zones", headers=AUTH, json={"name": "dmz", "interfaces": ["WAN"]})
    assert r.status_code == 422


def test_zones_enabled_setting_toggles(client):
    """The Zones page is gated by a UI-only setting, off by default."""
    s = client.get("/api/v1/settings", headers=AUTH).json()
    assert s["zones_enabled"] is False
    up = client.patch("/api/v1/settings", headers=AUTH, json={"zones_enabled": True})
    assert up.status_code == 200 and up.json()["zones_enabled"] is True
    assert client.get("/api/v1/settings", headers=AUTH).json()["zones_enabled"] is True


def test_policy_toggle_via_rule_endpoint_roundtrips(client):
    """A policy IS a rule, so disabling it through /rules is reflected in the matrix."""
    created = client.post("/api/v1/zones/policy", headers=AUTH, json={
        "from_zone": "trust", "to_zone": "any", "action": "accept", "protocol": "tcp",
        "dest_port": "443"}).json()["created"][0]
    client.patch(f"/api/v1/rules/{created}", headers=AUTH, json={"enabled": False})
    m = client.get("/api/v1/zones", headers=AUTH).json()
    pol = [p for p in m["policies"] if p["id"] == created][0]
    assert pol["enabled"] is False
