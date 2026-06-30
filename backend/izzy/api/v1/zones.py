"""Zone-based firewall view (F8): the from-zone -> to-zone policy matrix.

Zones are a lossless LENS over rules.csv, never a second source of truth: this router
only ever (a) edits zones.csv (the interface->zone membership) and (b) writes through to
rules.csv via the same validated rules engine the Rules page uses. Nothing here renders
to nft - rules.csv still does. Policy edit/disable/delete/reorder are done with the
existing /rules/{id} endpoints (each policy row carries its rule id), so this surface is
deliberately small: the matrix, zone-definition CRUD, a default-layout sync, and the
policy->rules expansion for adding a policy.
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ...models import ConfigValidationError, Rule, Zone, validate_ruleset, validate_zones
from ...store import CsvStore, GitStore
from ...zones import ZoneMap, build_matrix, default_zone_assignment, expand_policy_to_rules
from .auth import require_auth

router = APIRouter(prefix="/zones", tags=["zones"], dependencies=[Depends(require_auth)])


def _store() -> CsvStore:
    return CsvStore()


def _git() -> GitStore:
    return GitStore()


def _matrix(store: CsvStore) -> dict:
    interfaces = store.load_interfaces()
    m = build_matrix(store.load_rules(), store.load_zones(), interfaces)
    m["interfaces"] = [i.name for i in interfaces]
    return m


def _save_zones(zones: list[Zone]) -> None:
    """Validate the proposed zone set against current interfaces, then persist + stage."""
    store = _store()
    try:
        validate_zones(zones, store.load_interfaces())
    except ConfigValidationError as e:
        raise HTTPException(422, str(e))
    store.save_zones(zones)
    _git().add_all()


def _deny_index(rules: list[Rule]) -> int:
    for i, r in enumerate(rules):
        if r.locked and r.interface == "any":
            return i
    return len(rules)


def _stage_rules(rules: list[Rule]) -> None:
    store = _store()
    try:
        validate_ruleset(rules, store.load_interfaces(), store.load_settings())
    except ConfigValidationError as e:
        raise HTTPException(422, str(e))
    store.save_rules(rules)
    _git().add_all()


def _first_error(e: Exception) -> str:
    errs = getattr(e, "errors", None)
    if callable(errs):
        try:
            return errs()[0].get("msg", str(e)).removeprefix("Value error, ")
        except (IndexError, KeyError, TypeError):
            pass
    return str(e)


def _find_zone(zones: list[Zone], name: str) -> int:
    for i, z in enumerate(zones):
        if z.name.lower() == name.lower():
            return i
    raise HTTPException(404, f"No zone named {name!r}.")


# --- read ------------------------------------------------------------------
@router.get("")
def get_zones() -> dict:
    """Zone definitions + the full from->to policy matrix derived from rules.csv."""
    return _matrix(_store())


# --- zone-definition CRUD (writes zones.csv only; rules are untouched) ------
class ZoneBody(BaseModel):
    name: str
    interfaces: list[str] = []
    description: str = ""


class ZoneUpdate(BaseModel):
    name: Optional[str] = None
    interfaces: Optional[list[str]] = None
    description: Optional[str] = None


@router.post("", status_code=201)
def create_zone(body: ZoneBody) -> dict:
    store = _store()
    zones = store.load_zones()
    if any(z.name.lower() == body.name.strip().lower() for z in zones):
        raise HTTPException(422, f"a zone named {body.name!r} already exists.")
    try:
        zone = Zone(name=body.name, interfaces=",".join(body.interfaces), description=body.description)
    except ValueError as e:
        raise HTTPException(422, _first_error(e))
    zones.append(zone)
    _save_zones(zones)
    return _matrix(store)


@router.post("/sync")
def sync_zones() -> dict:
    """Replace zones.csv with the default layout derived from the interfaces (WAN ->
    'untrust', the rest -> 'trust'). The explicit rules->zones starting point."""
    store = _store()
    zones = default_zone_assignment(store.load_interfaces())
    _save_zones(zones)
    return _matrix(store)


@router.patch("/{name}")
def update_zone(name: str, body: ZoneUpdate) -> dict:
    store = _store()
    zones = store.load_zones()
    idx = _find_zone(zones, name)
    cur = zones[idx]
    new_name = cur.name if body.name is None else body.name
    new_ifaces = cur.interfaces if body.interfaces is None else ",".join(body.interfaces)
    new_desc = cur.description if body.description is None else body.description
    if body.name is not None and body.name.strip().lower() != cur.name.lower():
        if any(z.name.lower() == body.name.strip().lower() for z in zones):
            raise HTTPException(422, f"a zone named {body.name!r} already exists.")
    try:
        zones[idx] = Zone(name=new_name, interfaces=new_ifaces, description=new_desc)
    except ValueError as e:
        raise HTTPException(422, _first_error(e))
    _save_zones(zones)
    return _matrix(store)


@router.delete("/{name}")
def delete_zone(name: str) -> dict:
    """Remove a zone definition. Its interfaces fall back to self-zones; the underlying
    rules are untouched (a zone is only a label over them)."""
    store = _store()
    zones = store.load_zones()
    idx = _find_zone(zones, name)
    zones.pop(idx)
    _save_zones(zones)
    return _matrix(store)


# --- add a policy (zones -> rules expansion) -------------------------------
class PolicyCreate(BaseModel):
    from_zone: str
    to_zone: str
    action: Literal["accept", "drop", "reject"]
    family: Literal["ipv4", "ipv6", "both"] = "ipv4"
    protocol: str = ""
    dest_port: str = ""
    source: str = ""
    state: str = ""
    log: bool = False
    enabled: bool = True
    description: str = ""


@router.post("/policy", status_code=201)
def create_policy(body: PolicyCreate) -> dict:
    """Add a zone policy: expand it into one real rule per from-zone member interface and
    stage them above the Default Deny (zones -> rules). The honest demonstration that a
    zone policy IS a set of per-interface rules."""
    store = _store()
    interfaces = store.load_interfaces()
    zmap = ZoneMap(store.load_zones(), interfaces)
    try:
        params = expand_policy_to_rules(
            from_zone=body.from_zone, to_zone=body.to_zone, action=body.action,
            family=body.family, protocol=body.protocol, dest_port=body.dest_port,
            source=body.source, state=body.state, log=body.log, enabled=body.enabled,
            description=body.description, zmap=zmap,
        )
    except ValueError as e:
        raise HTTPException(422, str(e))
    if not params:
        raise HTTPException(422, "this policy expanded to no rules (the source zone has no interfaces).")

    rules = store.load_rules()
    deny_at = _deny_index(rules)
    created: list[str] = []
    for p in params:
        try:
            rule = Rule(id=store.next_rule_id(), locked=False, auto=False, **p)
        except ValueError as e:
            raise HTTPException(422, _first_error(e))
        rules.insert(deny_at, rule)
        deny_at += 1
        created.append(rule.id)
    _stage_rules(rules)
    return {"created": created, **_matrix(store)}
