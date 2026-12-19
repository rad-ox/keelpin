"""Discover installed editions without importing their implementations."""

import importlib
import importlib.util
import os
import sys

EDITIONS = ("free", "pro", "enterprise")
EXIT_EDITION_DENIED = 2
_CAPABILITIES = (
    ("compare", "delete-check", "pr-check", "draft-lock", "refresh-hashes", "validate-lock",
     "verify", "check-fixture", "doctor",
     "export-evidence-advisory", "verify-evidence-advisory"),
    ("bisect", "scan-workarounds", "batch"),
    ("--sandbox bwrap", "--sandbox auto",
     "export-evidence-signed", "verify-evidence-signed"),
)


class RuntimeSandboxError(RuntimeError):
    """The requested OS sandbox cannot be used."""


class EditionError(RuntimeSandboxError):
    def __init__(self, feature: str, tier: str, active: str):
        super().__init__(
            f"KP-E004: '{feature}' requires Keelpin {tier.title()} (active edition: {active}). "
            "See EDITIONS.md for commercial licensing or the complimentary Open-Source Maintainer Grant."
        )


def _plugin_name(tier: str) -> str:
    if tier not in EDITIONS[1:]:
        raise ValueError(f"unknown plugin edition: {tier}")
    name = f"keelpin_{tier}"
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    if os.path.isfile(os.path.join(root, name, "__init__.py")) and root not in sys.path:
        sys.path.insert(0, root)
    return name


def active_edition() -> str:
    requested = os.environ.get("KEELPIN_EDITION")
    ceiling = EDITIONS.index(requested) if requested in EDITIONS else len(EDITIONS) - 1
    available = 0
    for level in range(1, ceiling + 1):
        spec = importlib.util.find_spec(_plugin_name(EDITIONS[level]))
        if spec is None or spec.loader is None or spec.submodule_search_locations is None:
            break
        available = level
    return EDITIONS[available]


def edition_capabilities(edition: str) -> list[str]:
    return [feature for group in _CAPABILITIES[:EDITIONS.index(edition) + 1] for feature in group]


def require_edition(feature: str, tier: str) -> None:
    active = active_edition()
    if EDITIONS.index(active) < EDITIONS.index(tier):
        raise EditionError(feature, tier, active)


def edition_plugin(tier: str, feature: str):
    require_edition(feature, tier)
    return importlib.import_module(_plugin_name(tier))
