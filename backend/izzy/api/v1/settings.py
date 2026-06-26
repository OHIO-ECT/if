"""Global settings (key/value): ipv6_enabled, nat_enabled, commit-confirm timeout."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/settings", tags=["settings"], dependencies=[Depends(require_auth)])


class SettingsUpdate(BaseModel):
    ipv6_enabled: Optional[bool] = None
    nat_enabled: Optional[bool] = None
    commit_confirm_timeout: Optional[int] = None


@router.get("")
def get_settings() -> dict:
    s = CsvStore().load_settings()
    return {
        "ipv6_enabled": s.ipv6_enabled,
        "nat_enabled": s.nat_enabled,
        "commit_confirm_timeout": s.commit_confirm_timeout,
        **s.extras,
    }


@router.patch("")
def update_settings(body: SettingsUpdate) -> dict:
    store = CsvStore()
    s = store.load_settings()
    if body.ipv6_enabled is not None:
        s.ipv6_enabled = body.ipv6_enabled
    if body.nat_enabled is not None:
        s.nat_enabled = body.nat_enabled
    if body.commit_confirm_timeout is not None:
        if body.commit_confirm_timeout < 5:
            raise HTTPException(422, "commit_confirm_timeout must be at least 5 seconds.")
        s.commit_confirm_timeout = body.commit_confirm_timeout
    store.save_settings(s)
    GitStore().add_all()
    return {
        "ipv6_enabled": s.ipv6_enabled,
        "nat_enabled": s.nat_enabled,
        "commit_confirm_timeout": s.commit_confirm_timeout,
        **s.extras,
    }
