"""Static routes (rendered into systemd-networkd)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...models import Route
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/routes", tags=["routes"], dependencies=[Depends(require_auth)])


@router.get("")
def list_routes() -> list[dict]:
    return [r.model_dump() for r in CsvStore().load_routes()]


@router.put("")
def replace_routes(items: list[dict]) -> list[dict]:
    store = CsvStore()
    try:
        models = [Route(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    iface_names = {i.name for i in store.load_interfaces()}
    for r in models:
        if r.interface and r.interface not in iface_names:
            raise HTTPException(422, f"route references unknown interface {r.interface!r}.")
    store.save_routes(models)
    GitStore().add_all()
    return [m.model_dump() for m in models]
