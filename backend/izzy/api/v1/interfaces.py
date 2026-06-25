"""Interface definitions (logical name -> kernel device + addressing)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...models import Interface
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/interfaces", tags=["interfaces"], dependencies=[Depends(require_auth)])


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
    GitStore().add_all()
    return [m.model_dump() for m in models]
