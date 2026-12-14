"""API + lifecycle integration tests via TestClient (no-apply mode)."""

import base64
import time

import pytest
from fastapi.testclient import TestClient

from izzy.main import app

AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:admin").decode()}


@pytest.fixture
def client():
    with TestClient(app) as c:
        c.post("/api/v1/config/reset", headers=AUTH)  # clean baseline per test
        yield c


def test_auth_required(client):
    assert client.get("/api/v1/rules").status_code == 401
    bad = {"Authorization": "Basic " + base64.b64encode(b"itsclass:nope").decode()}
    assert client.get("/api/v1/rules", headers=bad).status_code == 401


def test_default_rules(client):
    ids = [r["id"] for r in client.get("/api/v1/rules", headers=AUTH).json()]
    # WAN return-traffic (r-0003) + WAN/LAN Allow All (r-0001 disabled, r-0002) +
    # to-firewall anti-lockout HTTP/icmp/dhcp (r-0005/6/7) + LAN DHCP/DNS server
    # (r-0008/9) + locked Default Deny (r-0099).
    assert ids == ["r-0003", "r-0001", "r-0002", "r-0005", "r-0006", "r-0007",
                   "r-0008", "r-0009", "r-0099"]


def test_create_inserts_above_deny(client):
    r = client.post("/api/v1/rules", headers=AUTH, json={
        "interface": "LAN", "action": "drop", "protocol": "tcp", "dest_port": "23"})
    assert r.status_code == 201
    ids = [x["id"] for x in client.get("/api/v1/rules", headers=AUTH).json()]
    assert ids[-1] == "r-0099"             # deny stays last
    assert r.json()["id"] in ids[:-1]      # new rule above it


def test_locked_deny_protected(client):
    assert client.delete("/api/v1/rules/r-0099", headers=AUTH).status_code == 422
    assert client.patch("/api/v1/rules/r-0099", headers=AUTH,
                        json={"interface": "LAN"}).status_code == 422
    ok = client.patch("/api/v1/rules/r-0099", headers=AUTH, json={"action": "reject"})
    assert ok.status_code == 200 and ok.json()["action"] == "reject"


def test_auto_rule_not_deletable_but_disablable(client):
    # r-0007 is the auto DHCP-client rule (config-defaults marks it auto)
    r = client.delete("/api/v1/rules/r-0007", headers=AUTH)
    assert r.status_code == 422 and "auto-generated" in r.json()["detail"]
    ok = client.patch("/api/v1/rules/r-0007", headers=AUTH, json={"enabled": False})
    assert ok.status_code == 200 and ok.json()["enabled"] is False


def test_return_traffic_rule_not_deletable_but_disablable(client):
    # r-0003 is the WAN established,related return-traffic rule (not locked)
    r = client.delete("/api/v1/rules/r-0003", headers=AUTH)
    assert r.status_code == 422 and "return-traffic" in r.json()["detail"]
    # disabling it is still allowed
    ok = client.patch("/api/v1/rules/r-0003", headers=AUTH, json={"enabled": False})
    assert ok.status_code == 200 and ok.json()["enabled"] is False


def test_move_cannot_pass_deny(client):
    client.post("/api/v1/rules", headers=AUTH, json={"interface": "LAN", "action": "drop"})
    rules = client.get("/api/v1/rules", headers=AUTH).json()
    new_id = [r["id"] for r in rules if not r["locked"] and r["interface"] == "LAN" and r["action"] == "drop"][0]
    # move down repeatedly; it must never end up after the deny
    for _ in range(5):
        client.post(f"/api/v1/rules/{new_id}/move", headers=AUTH, json={"direction": "down"})
    ids = [x["id"] for x in client.get("/api/v1/rules", headers=AUTH).json()]
    assert ids[-1] == "r-0099"


def test_commit_confirm_then_confirm(client):
    client.patch("/api/v1/rules/r-0099", headers=AUTH, json={"action": "reject"})
    r = client.post("/api/v1/config/apply", headers=AUTH, json={"message": "cc", "confirm": True})
    assert r.json()["pending_confirm"]
    assert client.post("/api/v1/config/confirm", headers=AUTH).status_code == 200
    # confirmed change stays
    deny = [x for x in client.get("/api/v1/rules", headers=AUTH).json() if x["id"] == "r-0099"][0]
    assert deny["action"] == "reject"


def test_commit_confirm_auto_revert(client):
    # 5s is the minimum allowed timeout; wait past it for the dead-man to fire.
    assert client.patch("/api/v1/settings", headers=AUTH,
                        json={"commit_confirm_timeout": 5}).status_code == 200
    client.patch("/api/v1/rules/r-0099", headers=AUTH, json={"action": "reject"})
    r = client.post("/api/v1/config/apply", headers=AUTH, json={"message": "cc", "confirm": True})
    assert r.json()["pending_confirm"]
    time.sleep(6.5)  # let the dead-man timer fire
    deny = [x for x in client.get("/api/v1/rules", headers=AUTH).json() if x["id"] == "r-0099"][0]
    assert deny["action"] == "drop"  # auto-reverted


def test_ipv6_gate(client):
    # rejected while ipv6 disabled
    r = client.post("/api/v1/rules", headers=AUTH, json={
        "interface": "LAN", "action": "accept", "family": "ipv6"})
    assert r.status_code == 422
    # allowed once enabled
    client.patch("/api/v1/settings", headers=AUTH, json={"ipv6_enabled": True})
    r = client.post("/api/v1/rules", headers=AUTH, json={
        "interface": "LAN", "action": "accept", "family": "ipv6", "source": "2001:db8::/32"})
    assert r.status_code == 201


def test_protocol_mode(client):
    s = client.get("/api/v1/settings", headers=AUTH).json()
    assert s["protocol_mode"] == "ipv4"
    assert s["ipv4_enabled"] is True and s["ipv6_enabled"] is False
    # switch to IPv6-only
    body = client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv6"}).json()
    assert body["protocol_mode"] == "ipv6"
    assert body["ipv4_enabled"] is False and body["ipv6_enabled"] is True
    # back-compat: the ipv6_enabled alias maps to 'both'
    assert client.patch("/api/v1/settings", headers=AUTH,
                        json={"ipv6_enabled": True}).json()["protocol_mode"] == "both"
    # an invalid mode is rejected
    assert client.patch("/api/v1/settings", headers=AUTH,
                        json={"protocol_mode": "nope"}).status_code == 422


def test_enabling_ipv6_defaults_wan_to_slaac(client):
    def wan_v6():
        ifaces = client.get("/api/v1/interfaces", headers=AUTH).json()
        return next(i for i in ifaces if i["name"] == "WAN")["ipv6_address"]

    assert wan_v6() == ""                       # no IPv6 at the IPv4 baseline
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "both"})
    assert wan_v6() == "slaac"                   # defaulted on enable
    # an explicit choice is never overridden: set WAN static, toggle IPv6 off then on
    ifaces = client.get("/api/v1/interfaces", headers=AUTH).json()
    for i in ifaces:
        if i["name"] == "WAN":
            i["ipv6_address"] = "2001:db8::1/64"
    client.put("/api/v1/interfaces", headers=AUTH, json=ifaces)
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv4"})
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv6"})
    assert wan_v6() == "2001:db8::1/64"


def test_enabling_ipv6_seeds_google_v6_dns(client):
    google = {"2001:4860:4860::8888", "2001:4860:4860::8844"}
    dns = client.get("/api/v1/dns", headers=AUTH).json()
    assert not (google & {d["address"] for d in dns})  # none at the IPv4 baseline
    # enabling IPv6 seeds both Google v6 servers as active upstreams
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "both"})
    seeded = [d for d in client.get("/api/v1/dns", headers=AUTH).json() if d["address"] in google]
    assert len(seeded) == 2
    assert all(d["type"] == "upstream" and d["enabled"] for d in seeded)
    # idempotent: toggling IPv6 off then on again does not duplicate them
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv4"})
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv6"})
    again = [d for d in client.get("/api/v1/dns", headers=AUTH).json() if d["address"] in google]
    assert len(again) == 2


def test_enabling_ipv6_seeds_ducky_aaaa(client):
    def ducky_aaaa():
        dns = client.get("/api/v1/dns", headers=AUTH).json()
        return [d for d in dns if d["type"] == "host" and d["record"] == "AAAA" and d["name"] == "ducky.lab"]

    assert not ducky_aaaa()                       # only the A record at the IPv4 baseline
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "both"})
    seeded = ducky_aaaa()
    assert len(seeded) == 1 and seeded[0]["enabled"]
    # idempotent: toggling IPv6 off then on does not add a second AAAA
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv4"})
    client.patch("/api/v1/settings", headers=AUTH, json={"protocol_mode": "ipv6"})
    assert len(ducky_aaaa()) == 1


def test_ssh_settings_roundtrip(client):
    # defaults: off, listen on all (empty list)
    s = client.get("/api/v1/settings", headers=AUTH).json()
    assert s["ssh_enabled"] is False
    assert s["ssh_listen"] == []
    # enable + restrict to LAN
    r = client.patch("/api/v1/settings", headers=AUTH,
                     json={"ssh_enabled": True, "ssh_listen": ["LAN"]})
    assert r.status_code == 200
    assert r.json()["ssh_enabled"] is True
    assert r.json()["ssh_listen"] == ["LAN"]
    # an unknown interface name is rejected
    bad = client.patch("/api/v1/settings", headers=AUTH, json={"ssh_listen": ["NOPE"]})
    assert bad.status_code == 422


def test_rename_interface_cascades_to_references(client):
    # LAN is referenced by rules, the DHCP scope, a zone, and sshd. Renaming it must
    # carry through to all of them, or the next Apply fails on the orphaned reference.
    client.post("/api/v1/zones", headers=AUTH, json={"name": "trust", "interfaces": ["LAN"]})
    client.patch("/api/v1/settings", headers=AUTH, json={"ssh_enabled": True, "ssh_listen": ["LAN"]})

    ifaces = client.get("/api/v1/interfaces", headers=AUTH).json()
    for i in ifaces:
        if i["name"] == "LAN":
            i["name"] = "LAN2"
    assert client.put("/api/v1/interfaces", headers=AUTH, json=ifaces).status_code == 200

    rules = client.get("/api/v1/rules", headers=AUTH).json()
    assert not any(r["interface"] == "LAN" for r in rules)   # nothing left on the old name
    assert any(r["interface"] == "LAN2" for r in rules)
    # the locked anti-lockout (LAN -> firewall) rule followed the rename, still locked
    lockout = next(r for r in rules if r["locked"] and r["direction"] == "to-firewall")
    assert lockout["interface"] == "LAN2"

    assert [d["interface"] for d in client.get("/api/v1/dhcp", headers=AUTH).json()] == ["LAN2"]
    trust = next(z for z in client.get("/api/v1/zones", headers=AUTH).json()["zones"] if z["name"] == "trust")
    assert trust["interfaces"] == ["LAN2"]
    assert client.get("/api/v1/settings", headers=AUTH).json()["ssh_listen"] == ["LAN2"]

    # The whole config still validates + applies - the orphaned-reference error is gone.
    r = client.post("/api/v1/config/apply", headers=AUTH, json={"message": "rename LAN"})
    assert r.status_code == 200


def test_rename_interface_to_reserved_name_rejected(client):
    ifaces = client.get("/api/v1/interfaces", headers=AUTH).json()
    for i in ifaces:
        if i["name"] == "LAN":
            i["name"] = "any"           # collides with the Default Deny wildcard
    assert client.put("/api/v1/interfaces", headers=AUTH, json=ifaces).status_code == 422


def test_export_is_zip(client):
    z = client.get("/api/v1/config/export", headers=AUTH)
    assert z.status_code == 200 and z.content[:2] == b"PK"


def test_routes_table_has_family(client):
    body = client.get("/api/v1/system/routes", headers=AUTH).json()
    assert "available" in body and isinstance(body["entries"], list)
    for e in body["entries"]:
        assert e["family"] in ("ipv4", "ipv6")  # every entry is tagged for the v4/v6 filter


def test_routes_sorted_by_protocol_then_specificity(client):
    entries = client.get("/api/v1/system/routes", headers=AUTH).json()["entries"]

    def plen(e):
        d = e["destination"]
        if d in ("", "default"):
            return 0
        if "/" in d:
            return int(d.split("/", 1)[1])
        return 128 if e["family"] == "ipv6" else 32

    # all IPv4 routes precede any IPv6 route
    seen_v6 = False
    for e in entries:
        if e["family"] == "ipv6":
            seen_v6 = True
        else:
            assert not seen_v6, "an IPv4 route appeared after an IPv6 route"
    # within each family, most specific first (non-increasing prefix length)
    for fam in ("ipv4", "ipv6"):
        plens = [plen(e) for e in entries if e["family"] == fam]
        assert plens == sorted(plens, reverse=True)


def test_interface_addrs_shape(client):
    r = client.get("/api/v1/system/interface-addrs", headers=AUTH)
    assert r.status_code == 200
    body = r.json()
    assert "available" in body and isinstance(body["addrs"], dict)


def test_cookie_login(client):
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "admin"})
    assert r.status_code == 200
    # cookie now authenticates without the Basic header
    assert client.get("/api/v1/rules").status_code == 200
