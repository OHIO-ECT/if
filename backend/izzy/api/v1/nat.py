"""NAT routes.

* Source NAT (masquerade): the master `nat_enabled` Settings flag plus the explicit
  list of source networks to NAT out the WAN (natmasq.csv).
* Destination NAT (port forwarding): the per-entry forwards in portforward.csv, rendered
  into the nft `prerouting` chain plus a matching `forward` accept.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...models import NatMasq, Nptv6, PortForward
from ...store import CsvStore, GitStore
from .auth import require_auth

router = APIRouter(prefix="/nat", tags=["nat"], dependencies=[Depends(require_auth)])


@router.get("/masquerade")
def list_masquerade() -> list[dict]:
    return [m.model_dump() for m in CsvStore().load_natmasq()]


@router.put("/masquerade")
def replace_masquerade(items: list[dict]) -> list[dict]:
    try:
        models = [NatMasq(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    CsvStore().save_natmasq(models)
    GitStore().add_all()
    return [m.model_dump() for m in models]


@router.get("/portforwards")
def list_portforwards() -> list[dict]:
    return [p.model_dump() for p in CsvStore().load_portforwards()]


@router.put("/portforwards")
def replace_portforwards(items: list[dict]) -> list[dict]:
    store = CsvStore()
    try:
        models = [PortForward(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    iface_names = {i.name for i in store.load_interfaces()}
    for p in models:
        if p.interface not in iface_names:
            raise HTTPException(422, f"port forward references unknown interface {p.interface!r}.")
    store.save_portforwards(models)
    GitStore().add_all()
    return [m.model_dump() for m in models]


@router.get("/nptv6")
def list_nptv6() -> list[dict]:
    return [n.model_dump() for n in CsvStore().load_nptv6()]


@router.put("/nptv6")
def replace_nptv6(items: list[dict]) -> list[dict]:
    store = CsvStore()
    try:
        models = [Nptv6(**row) for row in items]
    except ValueError as e:
        raise HTTPException(422, str(e))
    iface_names = {i.name for i in store.load_interfaces()}
    for n in models:
        if n.interface not in iface_names:
            raise HTTPException(422, f"NPTv6 map references unknown interface {n.interface!r}.")
    store.save_nptv6(models)
    GitStore().add_all()
    return [n.model_dump() for n in models]
