"""Lifecycle verbs over git: diff, apply (with commit-confirm), confirm, rollback,
savepoint, history, export, import, reset, discard.

Students never see git - they see these verbs. Every restore path runs through the
engine so it ends in re-render-and-reapply (the hard invariant).
"""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from ...apply import ApplyError, get_engine
from ...models import ConfigValidationError
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/config", tags=["config"], dependencies=[Depends(require_auth)])


@router.get("/status")
def status() -> dict:
    git = GitStore()
    engine = get_engine()
    return {
        "dirty": git.is_dirty() if git.initialized() else False,
        **engine.status(),
        "version": CsvStore().version(),
    }


@router.get("/diff")
def diff() -> dict:
    git = GitStore()
    if not git.initialized():
        return {"diff": ""}
    return {"diff": git.diff("HEAD")}


class ApplyBody(BaseModel):
    message: str = "Apply changes"
    confirm: bool = False  # if true, arm the commit-confirm dead-man timer


@router.post("/apply")
async def apply(body: ApplyBody) -> dict:
    engine = get_engine()
    timeout = None
    if body.confirm:
        timeout = CsvStore().load_settings().commit_confirm_timeout
    try:
        return await engine.apply_change(body.message, confirm_timeout=timeout)
    except (ConfigValidationError, ApplyError) as e:
        raise HTTPException(422, str(e))


@router.post("/confirm")
async def confirm() -> dict:
    try:
        return await get_engine().confirm()
    except ApplyError as e:
        raise HTTPException(409, str(e))


class RollbackBody(BaseModel):
    ref: str


@router.post("/rollback")
async def rollback(body: RollbackBody) -> dict:
    try:
        return await get_engine().rollback(body.ref)
    except (ConfigValidationError, ApplyError) as e:
        raise HTTPException(422, str(e))


@router.post("/reset")
async def reset() -> dict:
    try:
        return await get_engine().reset_defaults()
    except (ConfigValidationError, ApplyError) as e:
        raise HTTPException(422, str(e))


class SavepointBody(BaseModel):
    message: str
    tag: Optional[str] = None


@router.post("/savepoint")
def savepoint(body: SavepointBody) -> dict:
    git = GitStore()
    head = git.commit(body.message)
    if body.tag:
        git.tag(body.tag, body.message)
    return {"head": head, "tag": body.tag}


@router.get("/history")
def history() -> list[dict]:
    git = GitStore()
    if not git.initialized():
        return []
    return [c.__dict__ for c in git.log()]


@router.post("/discard")
async def discard() -> dict:
    """Throw away staged-but-unapplied edits; working tree back to HEAD."""
    git = GitStore()
    head = git.reset_to("HEAD")
    return {"head": head}


@router.get("/export")
def export() -> FileResponse:
    git = GitStore()
    out = Path(tempfile.mkstemp(prefix="izzy-export-", suffix=".zip")[1])
    git.archive_zip(out)
    name = f"{datetime.now():%Y_%m_%d-%H%M%S}-izzy-config.zip"
    return FileResponse(out, filename=name, media_type="application/zip")


@router.post("/import")
async def import_config(file: UploadFile) -> dict:
    data = await file.read()
    tmp = Path(tempfile.mkstemp(prefix="izzy-import-", suffix=".zip")[1])
    tmp.write_bytes(data)
    try:
        return await get_engine().import_zip(tmp)
    except (ConfigValidationError, ApplyError) as e:
        raise HTTPException(422, str(e))
    finally:
        tmp.unlink(missing_ok=True)
