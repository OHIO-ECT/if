"""The apply pipeline and commit-confirm engine.

Pipeline (every change and every restore):

    validate -> render -> nft -c (dry) -> apply live -> commit

Commit-confirm uses an asyncio dead-man timer on the uvicorn loop: an apply can be
made provisional with a timeout; if the student doesn't confirm in time it
auto-reverts (git reset to the prior commit, then re-render-and-reapply). The
pending token + prior hash + deadline are persisted to /run so a daemon restart
mid-window resumes or reverts.

Hard invariant: every restore/rollback/import/reset ends in re-render-and-reapply
(`reapply_from_tree`). A git checkout that skipped the re-render would silently
diverge the tree from the live services.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import secrets
import shutil
import subprocess
import time
from dataclasses import dataclass, field

from . import config
from .models import (
    ConfigValidationError,
    DhcpScope,
    DnsEntry,
    Interface,
    NatMasq,
    Nptv6,
    PortForward,
    Route,
    Rule,
    Settings,
    validate_config,
)
from .renderers import render_dnsmasq, render_jool, render_networkmanager, render_nft, render_sshd
from .store import CsvStore, GitStore

log = logging.getLogger("izzy.apply")


class ApplyError(RuntimeError):
    """A render/dry-check/live-apply step failed. Message is student-facing."""


@dataclass
class ConfigBundle:
    rules: list[Rule]
    interfaces: list[Interface]
    dhcp: list[DhcpScope]
    dns: list[DnsEntry]
    routes: list[Route]
    portforwards: list[PortForward]
    natmasq: list[NatMasq]
    nptv6: list[Nptv6]
    settings: Settings


@dataclass
class Rendered:
    nft: str
    dnsmasq: str
    networkmanager: dict[str, str] = field(default_factory=dict)


class Engine:
    """Owns the store, the git repo, and the apply/commit-confirm state machine."""

    def __init__(self, store: CsvStore | None = None, git: GitStore | None = None):
        self.store = store or CsvStore()
        self.git = git or GitStore()
        self._lock = asyncio.Lock()
        self._pending: dict | None = None
        self._revert_task: asyncio.Task | None = None

    # --- load / validate / render ------------------------------------------
    def load_bundle(self) -> ConfigBundle:
        return ConfigBundle(
            rules=self.store.load_rules(),
            interfaces=self.store.load_interfaces(),
            dhcp=self.store.load_dhcp(),
            dns=self.store.load_dns(),
            routes=self.store.load_routes(),
            portforwards=self.store.load_portforwards(),
            natmasq=self.store.load_natmasq(),
            nptv6=self.store.load_nptv6(),
            settings=self.store.load_settings(),
        )

    def validate(self, bundle: ConfigBundle) -> None:
        validate_config(
            rules=bundle.rules,
            interfaces=bundle.interfaces,
            settings=bundle.settings,
            dhcp=bundle.dhcp,
            routes=bundle.routes,
            portforwards=bundle.portforwards,
            nptv6=bundle.nptv6,
        )

    def render(self, bundle: ConfigBundle) -> Rendered:
        return Rendered(
            nft=render_nft(bundle.rules, bundle.interfaces, bundle.settings, bundle.portforwards, bundle.natmasq, bundle.nptv6),
            dnsmasq=render_dnsmasq(bundle.dhcp, bundle.dns, bundle.interfaces, bundle.settings),
            networkmanager=render_networkmanager(bundle.interfaces, bundle.routes, bundle.settings),
        )

    # --- dry-check + live apply --------------------------------------------
    def _dry_check_nft(self, ruleset: str) -> None:
        try:
            proc = subprocess.run(
                ["nft", "-c", "-f", "-"], input=ruleset, capture_output=True, text=True
            )
        except FileNotFoundError:
            if config.APPLY_LIVE:
                raise ApplyError("nft binary not found, but IZZY_APPLY is on.")
            log.warning("nft not found; skipping dry-check (dev mode).")
            return
        if proc.returncode == 0:
            return
        stderr = proc.stderr.strip()
        permissionish = any(
            s in stderr.lower()
            for s in ("not permitted", "permission denied", "cannot open")
        )
        if not config.APPLY_LIVE and permissionish:
            log.warning("nft dry-check skipped (no privilege in dev mode): %s", stderr)
            return
        raise ApplyError(f"nftables rejected the compiled ruleset:\n{stderr}")

    def _write_render_artifacts(self, rendered: Rendered) -> None:
        config.RENDER_DIR.mkdir(parents=True, exist_ok=True)
        config.NFT_RULESET_FILE.write_text(rendered.nft)
        (config.RENDER_DIR / "dnsmasq.conf").write_text(rendered.dnsmasq)

    def _apply_live(self, rendered: Rendered) -> None:
        self._write_render_artifacts(rendered)
        if not config.APPLY_LIVE:
            log.info("IZZY_APPLY off; rendered artifacts written, live apply skipped.")
            return

        # nftables - atomic replace of our table.
        self._run(["nft", "-f", str(config.NFT_RULESET_FILE)], "apply nftables ruleset")

        # dnsmasq - render conf then restart (DHCP config needs a restart).
        config.DNSMASQ_CONF_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.DNSMASQ_CONF_FILE.write_text(rendered.dnsmasq)
        self._run(["systemctl", "restart", "dnsmasq"], "reload dnsmasq", check=False)

        # NetworkManager - write keyfile profiles (mode 0600; NM ignores a
        # world-readable keyfile), reload them, then activate each connection.
        config.NM_CONN_DIR.mkdir(parents=True, exist_ok=True)
        for name, content in rendered.networkmanager.items():
            path = config.NM_CONN_DIR / name
            path.write_text(content)
            path.chmod(0o600)
        # Prune izzy-* keyfiles whose interface no longer exists (e.g. after a rename
        # or removal): the connection id is derived from the logical name, so a renamed
        # interface leaves its old izzy-<oldname> keyfile behind, still pinned to the
        # same device. Left in place it competes for that device on the next reload /
        # reboot. Only our own izzy-* profiles not in the current render are removed, so
        # a live interface (e.g. izzy-wan) and any user/system connection are untouched.
        for path in config.NM_CONN_DIR.glob("izzy-*.nmconnection"):
            if path.name not in rendered.networkmanager:
                path.unlink(missing_ok=True)
        self._run(["nmcli", "connection", "reload"], "reload NetworkManager", check=False)
        # Clear NM's auto-default "Wired connection N" profiles before bringing our
        # own up, so they cannot contend for the same device.
        self._delete_auto_wired()
        for name in rendered.networkmanager:
            conn_id = name[: -len(".nmconnection")]
            self._run(["nmcli", "connection", "up", conn_id], f"activate {conn_id}", check=False)

    # --- sshd: ListenAddress drop-in + service enable/disable ---------------
    def _live_iface_ips(self) -> dict[str, str]:
        """device -> first live IPv4 address, used to bind sshd on DHCP interfaces.

        Returns {} in dev mode or when `ip` is unavailable; the renderer then falls
        back to configured static addresses only."""
        if not config.APPLY_LIVE:
            return {}
        try:
            proc = subprocess.run(
                ["ip", "-json", "-4", "addr", "show"], capture_output=True, text=True, timeout=10
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}
        if proc.returncode != 0:
            return {}
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            return {}
        ips: dict[str, str] = {}
        for link in data:
            dev = link.get("ifname")
            for addr in link.get("addr_info", []):
                if addr.get("family") == "inet" and addr.get("local") and dev:
                    ips.setdefault(dev, addr["local"])
        return ips

    def _apply_ssh(self, bundle: ConfigBundle) -> None:
        """Render the sshd ListenAddress drop-in and bring the service into the
        configured state. Best-effort: a box without openssh-server installed (or a
        dev box without systemctl) must not fail the whole apply, so service calls
        use check=False."""
        s = bundle.settings
        conf = render_sshd(s, bundle.interfaces, self._live_iface_ips())
        # Always write a render artifact (RENDER_DIR is tmp + overridable) so the
        # compiled drop-in is inspectable in dev/tests; only the real /etc file is
        # written when applying live, matching the dnsmasq handling above.
        config.RENDER_DIR.mkdir(parents=True, exist_ok=True)
        (config.RENDER_DIR / "sshd_izzy.conf").write_text(conf)

        if not config.APPLY_LIVE:
            log.info("IZZY_APPLY off; sshd drop-in rendered, live write + service change skipped.")
            return

        config.SSHD_DROPIN_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.SSHD_DROPIN_FILE.write_text(conf)

        # Ubuntu 24.04 starts sshd from ssh.socket (socket activation). The socket listens
        # on port 22 by itself and ignores the ListenAddress drop-in, and stopping only
        # ssh.service leaves it listening: the next connection starts sshd again. So the
        # socket is always turned off, and sshd runs as a plain service when SSH is on.
        # Open sessions survive both (ssh.service uses KillMode=process).
        if s.ssh_enabled:
            self._run(["systemctl", "disable", "--now", "ssh.socket"], "disable the ssh socket", check=False)
            self._run(["systemctl", "enable", "--now", "ssh.service"], "enable sshd", check=False)
            # Reload so a changed ListenAddress takes effect without dropping sessions.
            self._run(["systemctl", "reload", "ssh.service"], "reload sshd", check=False)
        else:
            self._run(["systemctl", "disable", "--now", "ssh.socket", "ssh.service"], "disable sshd", check=False)

    # --- NAT64 (Jool): render the instance config + load/unload the module ---------
    def _wan_ipv4(self, interfaces) -> str | None:
        """The WAN interface's IPv4 (its static host address, else the live DHCP one),
        used as Jool's pool4 source for translated NAT64 traffic. None if unresolvable."""
        wan = next((i for i in interfaces if i.name == "WAN"), None)
        if wan is None:
            return None
        addr = (wan.ipv4_address or "").strip()
        if addr and addr != "dhcp":
            try:
                return str(ipaddress.ip_interface(addr).ip)
            except ValueError:
                return None
        return self._live_iface_ips().get(wan.device)

    def _apply_nat64(self, bundle: ConfigBundle) -> None:
        """Render the Jool NAT64 instance config and bring the kernel instance into the
        configured state. Best-effort: a box without the Jool module installed (or a dev
        box) must not fail the apply, so every jool/modprobe call uses check=False."""
        s = bundle.settings
        conf = render_jool(s, self._wan_ipv4(bundle.interfaces))
        config.RENDER_DIR.mkdir(parents=True, exist_ok=True)
        (config.RENDER_DIR / "jool-nat64.json").write_text(conf)

        if not config.APPLY_LIVE:
            log.info("IZZY_APPLY off; jool NAT64 config rendered, live load skipped.")
            return

        # The Jool CLI is only present once jool-tools is installed (full setup.sh, not
        # --update). Without it, skip the live load rather than fail the whole apply -
        # NAT64 stays an inert rendered artifact until the box is fully provisioned.
        if not shutil.which("jool"):
            log.info("jool not installed; NAT64 live load skipped (config rendered).")
            return

        if s.nat64_enabled and conf:
            self._run(["modprobe", "jool"], "load jool module", check=False)
            config.JOOL_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            config.JOOL_CONFIG_FILE.write_text(conf)
            # Remove any prior instance first so the reload fully replaces it (idempotent).
            if self._jool_instance_exists():
                self._run(["jool", "instance", "remove", config.JOOL_INSTANCE], "remove old jool instance", check=False)
            self._run(["jool", "file", "handle", str(config.JOOL_CONFIG_FILE)], "load jool NAT64 instance", check=False)
        else:
            # NAT64 off (or no v4 source resolvable): ensure the instance is gone.
            if self._jool_instance_exists():
                self._run(["jool", "instance", "remove", config.JOOL_INSTANCE], "remove jool instance", check=False)

    def _jool_instance_exists(self) -> bool:
        """True when the Jool module is loaded and our NAT64 instance is listed. Removing
        an instance that does not exist makes the module log a kernel error ("The requested
        instance does not exist"), which used to appear on every apply with NAT64 off."""
        if not os.path.isdir("/sys/module/jool"):
            return False
        try:
            proc = subprocess.run(["jool", "instance", "display"], capture_output=True, text=True, timeout=10)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
        return config.JOOL_INSTANCE in proc.stdout

    def _run(self, cmd: list[str], what: str, check: bool = True) -> None:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError:
            raise ApplyError(f"could not {what}: {cmd[0]} not found.")
        if check and proc.returncode != 0:
            raise ApplyError(f"could not {what}: {proc.stderr.strip()}")
        if proc.returncode != 0:
            log.warning("%s returned %d: %s", what, proc.returncode, proc.stderr.strip())

    def _delete_auto_wired(self) -> None:
        """Delete NetworkManager auto-default "Wired connection N" profiles so they
        do not compete with izzy's keyfiles. no-auto-default (conf.d) stops new ones
        from being created; this clears any already present (desktop install or a
        pre-policy boot). The prefix never matches our own izzy-* connections."""
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "NAME", "connection", "show"],
                capture_output=True, text=True,
            )
        except FileNotFoundError:
            return
        for name in proc.stdout.splitlines():
            if name.startswith("Wired connection"):
                self._run(["nmcli", "connection", "delete", name], f"delete {name}", check=False)

    # --- core: re-render and reapply the current tree (no commit) ----------
    def reapply_from_tree(self) -> None:
        bundle = self.load_bundle()
        self.validate(bundle)
        rendered = self.render(bundle)
        self._dry_check_nft(rendered.nft)
        self._apply_live(rendered)
        self._apply_ssh(bundle)
        self._apply_nat64(bundle)

    # --- public apply (with optional commit-confirm) -----------------------
    async def apply_change(self, message: str, confirm_timeout: int | None = None) -> dict:
        async with self._lock:
            prior = self.git.head() if self.git._has_head() else None

            bundle = self.load_bundle()
            try:
                self.validate(bundle)
                rendered = self.render(bundle)
                self._dry_check_nft(rendered.nft)
            except (ConfigValidationError, ApplyError):
                # Pre-apply failure: live untouched. Leave the edit in the working
                # tree so the student can read the error and fix it.
                raise

            try:
                self._apply_live(rendered)
                self._apply_ssh(bundle)
                self._apply_nat64(bundle)
            except ApplyError:
                # Live apply failed after dry-check passed (rare). Restore tree to
                # the last good commit and reapply it so tree == live.
                if prior:
                    self.git.reset_to(prior)
                    self.reapply_from_tree()
                raise

            new_head = self.git.commit(message)

            # supersede any pending confirm: building on top auto-confirms it.
            await self._cancel_pending()

            if confirm_timeout and prior:
                token = secrets.token_hex(8)
                deadline = time.time() + confirm_timeout
                self._pending = {"token": token, "prior": prior, "deadline": deadline}
                self._persist_pending()
                self._revert_task = asyncio.create_task(
                    self._dead_man(token, prior, confirm_timeout)
                )
                return {"head": new_head, "pending_confirm": token, "deadline": deadline}

            return {"head": new_head, "pending_confirm": None}

    async def confirm(self) -> dict:
        async with self._lock:
            if not self._pending:
                raise ApplyError("there is no pending change to confirm.")
            head = self.git.head()
            await self._cancel_pending()
            return {"confirmed": True, "head": head}

    async def _dead_man(self, token: str, prior: str, timeout: float) -> None:
        try:
            await asyncio.sleep(timeout)
        except asyncio.CancelledError:
            return
        async with self._lock:
            if not self._pending or self._pending["token"] != token:
                return
            log.warning("commit-confirm expired; auto-reverting to %s", prior[:8])
            self.git.reset_to(prior)
            self.reapply_from_tree()
            self._pending = None
            self._clear_persisted_pending()

    async def _cancel_pending(self) -> None:
        self._pending = None
        self._clear_persisted_pending()
        task, self._revert_task = self._revert_task, None
        if task and not task.done():
            task.cancel()

    # --- restores (each ends in reapply_from_tree) -------------------------
    async def rollback(self, ref: str) -> dict:
        async with self._lock:
            await self._cancel_pending()
            head = self.git.reset_to(ref)
            self.reapply_from_tree()
            return {"head": head}

    async def reset_defaults(self) -> dict:
        async with self._lock:
            await self._cancel_pending()
            self.store.reset_hwm()
            head = self.git.reset_to_default(wipe_history=True)
            self.reapply_from_tree()
            return {"head": head}

    async def import_zip(self, zip_path) -> dict:
        async with self._lock:
            await self._cancel_pending()
            self.git.import_zip(zip_path)
            head = self.git.commit("Import config")
            self.reapply_from_tree()
            return {"head": head}

    def status(self) -> dict:
        return {
            "pending_confirm": self._pending["token"] if self._pending else None,
            "deadline": self._pending["deadline"] if self._pending else None,
            "head": self.git.head() if self.git._has_head() else None,
            "apply_live": config.APPLY_LIVE,
        }

    # --- pending-confirm persistence (survives daemon restart) -------------
    def _persist_pending(self) -> None:
        config.RUN_DIR.mkdir(parents=True, exist_ok=True)
        config.PENDING_CONFIRM_FILE.write_text(json.dumps(self._pending))

    def _clear_persisted_pending(self) -> None:
        config.PENDING_CONFIRM_FILE.unlink(missing_ok=True)

    async def resume_pending(self) -> None:
        """On startup: re-arm or immediately fire an in-flight commit-confirm."""
        if not config.PENDING_CONFIRM_FILE.exists():
            return
        try:
            data = json.loads(config.PENDING_CONFIRM_FILE.read_text())
        except (ValueError, OSError):
            self._clear_persisted_pending()
            return
        remaining = data["deadline"] - time.time()
        self._pending = data
        if remaining <= 0:
            log.warning("pending commit-confirm already expired at startup; reverting.")
            async with self._lock:
                self.git.reset_to(data["prior"])
                self.reapply_from_tree()
                self._pending = None
                self._clear_persisted_pending()
        else:
            self._revert_task = asyncio.create_task(
                self._dead_man(data["token"], data["prior"], remaining)
            )


_engine: Engine | None = None


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        _engine = Engine()
    return _engine
