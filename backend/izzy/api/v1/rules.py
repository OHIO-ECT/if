"""Forward-chain rule CRUD + reorder.

Mutations write to the working tree (stage) and validate immediately so the student
sees a teaching error at edit time. They do NOT apply live - that's an explicit
verb in config.py (stage -> diff -> apply -> confirm). Locked-row and
"nothing below the Default Deny" invariants are enforced here.
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ...models import ConfigValidationError, Rule, validate_ruleset
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/rules", tags=["rules"], dependencies=[Depends(require_auth)])


def _store() -> CsvStore:
    return CsvStore()


def _git() -> GitStore:
    return GitStore()


def _stage(rules: list[Rule]) -> None:
    """Validate the proposed ruleset against current interfaces/settings, then save."""
    store = _store()
    try:
        validate_ruleset(rules, store.load_interfaces(), store.load_settings())
    except ConfigValidationError as e:
        raise HTTPException(422, str(e))
    store.save_rules(rules)
    _git().add_all()


def _find(rules: list[Rule], rule_id: str) -> int:
    for i, r in enumerate(rules):
        if r.id == rule_id:
            return i
    raise HTTPException(404, f"No rule with id {rule_id!r}.")


def _deny_index(rules: list[Rule]) -> int:
    """Index of the locked Default Deny (interface=any) - the floor new rules sit above.
    Other locked rules (e.g. the LAN anti-lockout allow) are not the floor."""
    for i, r in enumerate(rules):
        if r.locked and r.interface == "any":
            return i
    return len(rules)


class RuleCreate(BaseModel):
    interface: str
    direction: Literal["through", "to-firewall"] = "through"
    family: Literal["ipv4", "ipv6", "both", "any"] = "ipv4"
    action: Literal["accept", "drop", "reject"]
    source: str = ""
    destination: str = ""
    protocol: str = ""
    dest_port: str = ""
    state: str = ""
    enabled: bool = True
    log: bool = False
    description: str = ""
    position: Optional[int] = None  # index among rules; default: just above Default Deny


class RuleUpdate(BaseModel):
    interface: Optional[str] = None
    direction: Optional[Literal["through", "to-firewall"]] = None
    family: Optional[Literal["ipv4", "ipv6", "both", "any"]] = None
    action: Optional[Literal["accept", "drop", "reject"]] = None
    source: Optional[str] = None
    destination: Optional[str] = None
    protocol: Optional[str] = None
    dest_port: Optional[str] = None
    state: Optional[str] = None
    enabled: Optional[bool] = None
    log: Optional[bool] = None
    description: Optional[str] = None


@router.get("")
def list_rules() -> list[dict]:
    return [r.model_dump() for r in _store().load_rules()]


@router.post("", status_code=201)
def create_rule(body: RuleCreate) -> dict:
    store = _store()
    rules = store.load_rules()
    deny_at = _deny_index(rules)

    try:
        rule = Rule(id=store.next_rule_id(), locked=False, **body.model_dump(exclude={"position"}))
    except ValueError as e:
        raise HTTPException(422, _first_error(e))

    pos = body.position if body.position is not None else deny_at
    pos = max(0, min(pos, deny_at))  # never below the Default Deny
    rules.insert(pos, rule)
    _stage(rules)
    return rule.model_dump()


@router.patch("/{rule_id}")
def update_rule(rule_id: str, body: RuleUpdate) -> dict:
    store = _store()
    rules = store.load_rules()
    idx = _find(rules, rule_id)
    current = rules[idx]
    changes = body.model_dump(exclude_unset=True)

    if current.locked:
        if current.interface == "any":
            # The Default Deny: only the verdict (drop<->reject) is editable.
            illegal = set(changes) - {"action"}
            if illegal:
                raise HTTPException(
                    422,
                    f"the Default Deny is locked; only its action (drop/reject) is editable, "
                    f"not {sorted(illegal)}.",
                )
            if changes.get("action") not in ("drop", "reject"):
                raise HTTPException(422, "the Default Deny action must be drop or reject.")
        else:
            # Other locked rule (e.g. the LAN anti-lockout allow): fully immutable.
            raise HTTPException(422, "this rule is locked (anti-lockout) and cannot be edited.")

    try:
        updated = current.model_copy(update=changes)
        updated = Rule(**updated.model_dump())  # re-run validators
    except ValueError as e:
        raise HTTPException(422, _first_error(e))

    rules[idx] = updated
    _stage(rules)
    return updated.model_dump()


@router.delete("/{rule_id}", status_code=204)
def delete_rule(rule_id: str) -> None:
    store = _store()
    rules = store.load_rules()
    idx = _find(rules, rule_id)
    if rules[idx].locked:
        raise HTTPException(422, "this rule is locked and cannot be deleted.")
    if rules[idx].auto:
        raise HTTPException(
            422,
            "auto-generated rules are managed from the interface/protocol configuration; "
            "they can be disabled but not deleted (one returns when the config needs it).",
        )
    if "established" in (rules[idx].state or ""):
        raise HTTPException(
            422,
            "return-traffic (established/related) rules keep replies flowing, so the LAN "
            "keeps internet access; they can be disabled but not deleted.",
        )
    rules.pop(idx)
    _stage(rules)


class MoveBody(BaseModel):
    direction: Optional[Literal["up", "down"]] = None
    position: Optional[int] = None


@router.post("/{rule_id}/move")
def move_rule(rule_id: str, body: MoveBody) -> list[dict]:
    store = _store()
    rules = store.load_rules()
    idx = _find(rules, rule_id)
    if rules[idx].locked:
        raise HTTPException(422, "this rule is locked and cannot be moved.")

    deny_at = _deny_index(rules)
    if body.direction == "up":
        new = max(0, idx - 1)
    elif body.direction == "down":
        new = idx + 1
    elif body.position is not None:
        new = body.position
    else:
        raise HTTPException(422, "provide a direction ('up'/'down') or a position.")

    new = max(0, min(new, deny_at - 1))  # may never reach or pass the Default Deny
    rule = rules.pop(idx)
    rules.insert(new, rule)
    _stage(rules)
    return [r.model_dump() for r in rules]


def _first_error(e: Exception) -> str:
    """Pull a clean teaching message out of a Pydantic ValidationError."""
    errs = getattr(e, "errors", None)
    if callable(errs):
        try:
            msg = errs()[0].get("msg", str(e))
            # Pydantic v2 prefixes custom ValueError messages with "Value error, ".
            return msg.removeprefix("Value error, ")
        except (IndexError, KeyError, TypeError):
            pass
    return str(e)
