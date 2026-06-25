"""DNS upstreams + static host records (rendered into dnsmasq)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...models import DnsEntry
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/dns", tags=["dns"], dependencies=[Depends(require_auth)])


@router.get("")
def list_dns() -> list[dict]:
    return [d.model_dump() for d in CsvStore().load_dns()]


@router.put("")
def replace_dns(items: list[dict]) -> list[dict]:
    try:
        models = [DnsEntry(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    CsvStore().save_dns(models)
    GitStore().add_all()
    return [m.model_dump() for m in models]
