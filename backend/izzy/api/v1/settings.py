"""Global settings (key/value): ipv6_enabled, nat_enabled, ssh, commit-confirm timeout."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/settings", tags=["settings"], dependencies=[Depends(require_auth)])


class SettingsUpdate(BaseModel):
    ipv6_enabled: Optional[bool] = None
    nat_enabled: Optional[bool] = None
    ssh_enabled: Optional[bool] = None
    # Interface names sshd should listen on; empty list = all interfaces.
    ssh_listen: Optional[List[str]] = None
    commit_confirm_timeout: Optional[int] = None


def _view(s) -> dict:
    return {
        "ipv6_enabled": s.ipv6_enabled,
        "nat_enabled": s.nat_enabled,
        "ssh_enabled": s.ssh_enabled,
        "ssh_listen": s.ssh_listen_names(),
        "commit_confirm_timeout": s.commit_confirm_timeout,
        **s.extras,
    }


@router.get("")
def get_settings() -> dict:
    return _view(CsvStore().load_settings())


@router.patch("")
def update_settings(body: SettingsUpdate) -> dict:
    store = CsvStore()
    s = store.load_settings()
    if body.ipv6_enabled is not None:
        s.ipv6_enabled = body.ipv6_enabled
    if body.nat_enabled is not None:
        s.nat_enabled = body.nat_enabled
    if body.ssh_enabled is not None:
        s.ssh_enabled = body.ssh_enabled
    if body.ssh_listen is not None:
        names = [n.strip() for n in body.ssh_listen if n.strip()]
        valid = {i.name for i in store.load_interfaces()}
        unknown = [n for n in names if n not in valid]
        if unknown:
            raise HTTPException(422, f"unknown interface(s) for ssh_listen: {', '.join(unknown)}")
        s.ssh_listen = ",".join(names)
    if body.commit_confirm_timeout is not None:
        if body.commit_confirm_timeout < 5:
            raise HTTPException(422, "commit_confirm_timeout must be at least 5 seconds.")
        s.commit_confirm_timeout = body.commit_confirm_timeout
    store.save_settings(s)
    GitStore().add_all()
    return _view(s)
