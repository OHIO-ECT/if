"""Interface definitions (logical name -> kernel device + addressing)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...autorules import sync_auto_rules
from ...models import Interface
from ...netdetect import build_interfaces_from_nics, kernel_devices
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/interfaces", tags=["interfaces"], dependencies=[Depends(require_auth)])


@router.get("/devices")
def list_devices() -> list[dict]:
    """Available kernel network devices (for the Device dropdown)."""
    return kernel_devices()


@router.post("/autodetect")
def autodetect() -> list[dict]:
    """Populate the interface list from the system's NICs: WAN, LAN, OPT1, ...

    Stages the result (saves + git add); the caller still Applies to go live.
    """
    items = build_interfaces_from_nics()
    if not items:
        raise HTTPException(422, "No network devices were detected on this system.")
    store = CsvStore()
    store.save_interfaces(items)
    sync_auto_rules(store)
    GitStore().add_all()
    return [i.model_dump() for i in items]


@router.get("")
def list_interfaces() -> list[dict]:
    return [i.model_dump() for i in CsvStore().load_interfaces()]


@router.put("")
def replace_interfaces(items: list[dict]) -> list[dict]:
    try:
        models = [Interface(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    names = [m.name for m in models]
    if len(names) != len(set(names)):
        raise HTTPException(422, "interface names must be unique.")
    store = CsvStore()
    store.save_interfaces(models)
    sync_auto_rules(store)
    GitStore().add_all()
    return [m.model_dump() for m in models]
