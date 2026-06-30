"""Pydantic v2 schemas + cross-file validators for the Izzy config tree."""

from .schemas import (
    CsvModel,
    DhcpScope,
    DnsEntry,
    Interface,
    NatMasq,
    Nptv6,
    PortForward,
    Route,
    Rule,
    Settings,
    User,
    Zone,
)
from .validators import (
    ConfigValidationError,
    validate_config,
    validate_ruleset,
    validate_zones,
)

__all__ = [
    "CsvModel",
    "DhcpScope",
    "DnsEntry",
    "Interface",
    "NatMasq",
    "Nptv6",
    "PortForward",
    "Route",
    "Rule",
    "Settings",
    "User",
    "Zone",
    "ConfigValidationError",
    "validate_config",
    "validate_ruleset",
    "validate_zones",
]
