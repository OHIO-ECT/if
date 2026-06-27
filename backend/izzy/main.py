"""FastAPI app + daemon entrypoint.

Binds a Unix socket (the only thing nginx proxies to). On startup it ensures the
config tree exists as a git repo tagged `default`, and resumes any in-flight
commit-confirm. nginx serves the static UI; for development the app can also serve
`frontend/` directly when run over TCP.
"""

from __future__ import annotations

import contextlib
import grp
import logging
import os
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from . import config
from .api.v1 import api_router
from .apply import get_engine
from .store import GitStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("izzy")


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    config.ensure_runtime_dirs()
    GitStore().init_if_needed()
    engine = get_engine()
    await engine.resume_pending()
    _chmod_socket()  # socket is bound by the time startup runs
    log.info("Izzy backend ready (apply_live=%s, config=%s)", config.APPLY_LIVE, config.CONFIG_DIR)
    yield


app = FastAPI(
    title="Izzy Firewall API",
    version="1.0.0",
    description="A teaching firewall: CSV intent compiled to live nftables/dnsmasq/NetworkManager.",
    lifespan=lifespan,
    # The interactive API reference lives under /api/v1 (reachable through the existing
    # nginx /api/v1/ proxy), freeing the top-level /docs for project documentation.
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    openapi_url="/api/v1/openapi.json",
)
app.include_router(api_router)


@app.get("/healthz", tags=["meta"])
def healthz() -> dict:
    return {"ok": True, "service": "izzy-backend"}


# Dev convenience: serve the static UI when the frontend dir is present. In
# production nginx serves it and only proxies /api/v1 to this socket.
_frontend = Path(__file__).resolve().parents[2] / "frontend"
if _frontend.is_dir():
    app.mount("/", StaticFiles(directory=str(_frontend), html=True), name="frontend")


def _chmod_socket() -> None:
    """Make the socket group-readable by www-data so nginx can connect."""
    sock = config.SOCKET_PATH
    if not sock.exists():
        return
    with contextlib.suppress(Exception):
        os.chmod(sock, 0o660)
    with contextlib.suppress(KeyError, PermissionError):
        gid = grp.getgrnam("www-data").gr_gid
        os.chown(sock, -1, gid)


def run() -> None:
    """Entrypoint: bind the Unix socket (or TCP for dev via IZZY_HTTP)."""
    config.ensure_runtime_dirs()
    http = os.environ.get("IZZY_HTTP")  # e.g. "127.0.0.1:8080" for local dev
    if http:
        host, _, port = http.partition(":")
        uvicorn.run(app, host=host or "127.0.0.1", port=int(port or 8080))
    else:
        config.SOCKET_PATH.unlink(missing_ok=True)
        server = uvicorn.Server(uvicorn.Config(app, uds=str(config.SOCKET_PATH)))
        server.run()


if __name__ == "__main__":
    run()
