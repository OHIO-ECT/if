"""Atomic, order-preserving CSV reader/writer for the config tree.

The store is the only thing that touches CSV bytes. It preserves column order
(from each model's ``CSV_COLUMNS``) and row order (lists, never dict-keyed), and
writes atomically (temp file in the same dir -> fsync -> rename) so a crash never
leaves a half-written file. It also owns stable rule-id assignment: ids are
monotonic and never reused, even after the highest-numbered rule is deleted.
"""

from __future__ import annotations

import csv
import os
import tempfile
from pathlib import Path

from .. import config
from ..models import DhcpScope, DnsEntry, Interface, NatMasq, Nptv6, PortForward, Route, Rule, Settings, User, Zone


def _read_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as f:
        return [dict(row) for row in csv.DictReader(f)]


def _atomic_write(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in rows:
                writer.writerow({k: row.get(k, "") for k in fieldnames})
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        finally:
            raise


class CsvStore:
    """Typed load/save for each CSV file, bound to a config directory."""

    def __init__(self, config_dir: Path | None = None):
        self.dir = Path(config_dir) if config_dir else config.CONFIG_DIR

    def _p(self, name: str) -> Path:
        return self.dir / name

    # --- rules --------------------------------------------------------------
    def load_rules(self) -> list[Rule]:
        return [Rule(**row) for row in _read_rows(self._p("rules.csv"))]

    def save_rules(self, rules: list[Rule]) -> None:
        _atomic_write(self._p("rules.csv"), Rule.CSV_COLUMNS, [r.to_row() for r in rules])

    def next_rule_id(self) -> str:
        """Allocate the next stable rule id; monotonic, never reused."""
        nums = []
        for r in self.load_rules():
            if r.id.startswith("r-") and r.id[2:].isdigit():
                nums.append(int(r.id[2:]))
        max_existing = max(nums) if nums else 0
        n = max(max_existing, self._read_hwm()) + 1
        self._write_hwm(n)
        return f"r-{n:04d}"

    def _hwm_path(self) -> Path:
        return config.VAR_DIR / "rule-id-hwm"

    def _read_hwm(self) -> int:
        try:
            return int(self._hwm_path().read_text().strip())
        except (FileNotFoundError, ValueError):
            return 0

    def _write_hwm(self, n: int) -> None:
        config.VAR_DIR.mkdir(parents=True, exist_ok=True)
        self._hwm_path().write_text(str(n))

    def reset_hwm(self) -> None:
        self._hwm_path().unlink(missing_ok=True)

    # --- interfaces ---------------------------------------------------------
    def load_interfaces(self) -> list[Interface]:
        return [Interface(**row) for row in _read_rows(self._p("interfaces.csv"))]

    def save_interfaces(self, items: list[Interface]) -> None:
        _atomic_write(self._p("interfaces.csv"), Interface.CSV_COLUMNS, [i.to_row() for i in items])

    # --- dhcp ---------------------------------------------------------------
    def load_dhcp(self) -> list[DhcpScope]:
        return [DhcpScope(**row) for row in _read_rows(self._p("dhcp.csv"))]

    def save_dhcp(self, items: list[DhcpScope]) -> None:
        _atomic_write(self._p("dhcp.csv"), DhcpScope.CSV_COLUMNS, [i.to_row() for i in items])

    # --- dns ----------------------------------------------------------------
    def load_dns(self) -> list[DnsEntry]:
        return [DnsEntry(**row) for row in _read_rows(self._p("dns.csv"))]

    def save_dns(self, items: list[DnsEntry]) -> None:
        _atomic_write(self._p("dns.csv"), DnsEntry.CSV_COLUMNS, [i.to_row() for i in items])

    # --- routes -------------------------------------------------------------
    def load_routes(self) -> list[Route]:
        return [Route(**row) for row in _read_rows(self._p("routes.csv"))]

    def save_routes(self, items: list[Route]) -> None:
        _atomic_write(self._p("routes.csv"), Route.CSV_COLUMNS, [i.to_row() for i in items])

    # --- port forwards (DNAT) -----------------------------------------------
    def load_portforwards(self) -> list[PortForward]:
        return [PortForward(**row) for row in _read_rows(self._p("portforward.csv"))]

    def save_portforwards(self, items: list[PortForward]) -> None:
        _atomic_write(self._p("portforward.csv"), PortForward.CSV_COLUMNS, [i.to_row() for i in items])

    # --- NAT masquerade source networks -------------------------------------
    def load_natmasq(self) -> list[NatMasq]:
        return [NatMasq(**row) for row in _read_rows(self._p("natmasq.csv"))]

    def save_natmasq(self, items: list[NatMasq]) -> None:
        _atomic_write(self._p("natmasq.csv"), NatMasq.CSV_COLUMNS, [i.to_row() for i in items])

    # --- nptv6 (stateless IPv6 prefix translation) --------------------------
    def load_nptv6(self) -> list[Nptv6]:
        return [Nptv6(**row) for row in _read_rows(self._p("nptv6.csv"))]

    def save_nptv6(self, items: list[Nptv6]) -> None:
        _atomic_write(self._p("nptv6.csv"), Nptv6.CSV_COLUMNS, [i.to_row() for i in items])

    # --- zones (F8 zone-based firewall lens; never renders, see zones.py) ----
    def load_zones(self) -> list[Zone]:
        return [Zone(**row) for row in _read_rows(self._p("zones.csv"))]

    def save_zones(self, items: list[Zone]) -> None:
        _atomic_write(self._p("zones.csv"), Zone.CSV_COLUMNS, [z.to_row() for z in items])

    # --- users --------------------------------------------------------------
    def load_users(self) -> list[User]:
        return [User(**row) for row in _read_rows(self._p("users.csv"))]

    # --- settings -----------------------------------------------------------
    def load_settings(self) -> Settings:
        return Settings.from_rows(_read_rows(self._p("settings.csv")))

    def save_settings(self, settings: Settings) -> None:
        _atomic_write(self._p("settings.csv"), ["key", "value"], settings.to_rows())

    # --- version ------------------------------------------------------------
    def version(self) -> str:
        p = self._p("VERSION")
        return p.read_text().strip() if p.exists() else "0"
