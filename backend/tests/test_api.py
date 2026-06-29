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
    # to-firewall management/icmp/dhcp (r-0005/6/7) + locked Default Deny (r-0099).
    assert ids == ["r-0003", "r-0001", "r-0002", "r-0005", "r-0006", "r-0007", "r-0099"]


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


def test_export_is_zip(client):
    z = client.get("/api/v1/config/export", headers=AUTH)
    assert z.status_code == 200 and z.content[:2] == b"PK"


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
