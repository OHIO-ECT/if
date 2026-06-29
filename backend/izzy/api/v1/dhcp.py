"""DHCP scopes (rendered into dnsmasq)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...autorules import sync_auto_rules
from ...models import DhcpScope
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/dhcp", tags=["dhcp"], dependencies=[Depends(require_auth)])


@router.get("")
def list_scopes() -> list[dict]:
    return [s.model_dump() for s in CsvStore().load_dhcp()]


@router.put("")
def replace_scopes(items: list[dict]) -> list[dict]:
    store = CsvStore()
    try:
        models = [DhcpScope(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    iface_names = {i.name for i in store.load_interfaces()}
    for s in models:
        if s.interface not in iface_names:
            raise HTTPException(422, f"DHCP scope references unknown interface {s.interface!r}.")
    store.save_dhcp(models)
    sync_auto_rules(store)  # add/remove the DHCP/DNS server auto rules for these scopes
    GitStore().add_all()
    return [m.model_dump() for m in models]
