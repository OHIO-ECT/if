"""Aggregate all /api/v1 routers."""

from fastapi import APIRouter

from . import auth, config, dhcp, dns, interfaces, nat, routes, rules, settings, system, zones

api_router = APIRouter(prefix="/api/v1")
for module in (auth, rules, zones, interfaces, dhcp, dns, routes, nat, settings, system, config):
    api_router.include_router(module.router)

__all__ = ["api_router"]
