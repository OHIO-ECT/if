"""Interface definitions (logical name -> kernel device + addressing)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from ...autorules import sync_auto_rules
from ...models import Interface
from ...netdetect import build_interfaces_from_nics, kernel_devices
from ...store import CsvStore, GitStore
from .auth import require_auth

# Reserved interface names: 'any' is the rule wildcard (the locked Default Deny) and
# 'firewall' is the box itself in the zone model; a real interface must not shadow them.
RESERVED_NAMES = {"any", "firewall"}

router = APIRouter(prefix="/interfaces", tags=["interfaces"], dependencies=[Depends(require_auth)])


def _detect_renames(old: list[Interface], new: list[Interface]) -> dict[str, str]:
    """Map old name -> new name for interfaces that were renamed in this save.

    The stable identity is the kernel ``device``: a PUT replaces the whole list and
    carries no row ids, so a row whose device matches an existing interface's device
    but whose name changed is a rename (not a delete + add). Renaming the device at the
    same time is treated as a new interface, not a rename - that case is ambiguous.
    """
    old_by_dev = {i.device: i.name for i in old if i.device}
    renames: dict[str, str] = {}
    for m in new:
        prev = old_by_dev.get(m.device)
        if prev and prev != m.name:
            renames[prev] = m.name
    return renames


def rename_interface_refs(store: CsvStore, renames: dict[str, str]) -> None:
    """Cascade interface renames across every file that references an interface by name,
    so renaming (e.g.) LAN never orphans a rule / DHCP scope / route / port-forward /
    NPTv6 map / zone member / sshd bind. Without this the save succeeds but the next
    Apply fails validation ("rule ... references interface 'LAN', which is not defined").
    """
    if not renames:
        return
    sub = lambda n: renames.get(n, n)  # noqa: E731 - single-name remap

    def remap(items, field):
        """Rewrite a single interface-name field on each row; save only if changed."""
        if any(getattr(it, field) in renames for it in items):
            return [it.model_copy(update={field: sub(getattr(it, field))})
                    if getattr(it, field) in renames else it for it in items]
        return None

    if (rows := remap(store.load_rules(), "interface")) is not None:
        store.save_rules(rows)
    if (rows := remap(store.load_dhcp(), "interface")) is not None:
        store.save_dhcp(rows)
    if (rows := remap(store.load_routes(), "interface")) is not None:
        store.save_routes(rows)
    if (rows := remap(store.load_portforwards(), "interface")) is not None:
        store.save_portforwards(rows)
    if (rows := remap(store.load_nptv6(), "interface")) is not None:
        store.save_nptv6(rows)

    # Zones list interfaces as a comma-separated member string; remap each member.
    zones = store.load_zones()
    if any(m in renames for z in zones for m in z.members()):
        store.save_zones([
            z.model_copy(update={"interfaces": ",".join(sub(m) for m in z.members())})
            if any(m in renames for m in z.members()) else z
            for z in zones
        ])

    # ssh_listen is a comma-separated list of interface names in settings.
    settings = store.load_settings()
    listen = settings.ssh_listen_names()
    if any(n in renames for n in listen):
        store.save_settings(settings.model_copy(
            update={"ssh_listen": ",".join(sub(n) for n in listen)}))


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
    for m in models:
        if m.name.lower() in RESERVED_NAMES:
            raise HTTPException(
                422,
                f"{m.name!r} is a reserved name ('any' = the Default Deny wildcard, "
                f"'firewall' = the box itself); pick another name like LAN or OPT1.",
            )
    store = CsvStore()
    # Detect renames against the currently-stored list BEFORE overwriting it, then
    # cascade so a rename carries through to every file that references the interface
    # (rules, DHCP, routes, port-forwards, NPTv6, zones, sshd) instead of orphaning them.
    renames = _detect_renames(store.load_interfaces(), models)
    store.save_interfaces(models)
    rename_interface_refs(store, renames)
    sync_auto_rules(store)
    GitStore().add_all()
    return [m.model_dump() for m in models]
