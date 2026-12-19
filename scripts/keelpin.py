#!/usr/bin/env python3
"""Keelpin CLI entry point; load the consumer engine only for real work."""

from __future__ import annotations

from importlib import import_module
import sys

KEELPIN_VERSION = "0.3.0"
EXIT_ERROR = 3
_PRO_COMMANDS = ("bisect", "scan-workarounds", "batch", "explore-removals", "trace-removal",
                 "draft-removal", "suggest-boundaries")
_EVIDENCE_COMMANDS = ("export-evidence", "verify-evidence")
_ENTERPRISE_COMMANDS: tuple[str, ...] = ()
_EVIDENCE_HELP = (
    "emit a canonical local evidence/1 carrier (unsigned advisory in Free; signing requires Enterprise)",
    "verify a canonical local evidence/1 carrier (unsigned advisory in Free; signed checks require Enterprise)",
)
_COMMAND_HELP = {
    "compare": "compare pinned consumer properties between base and candidate dependency versions",
    "pr-check": "check a Renovate/Dependabot PR lockfile diff with cache reuse and optional compound removal",
    "verify": "verify a compare or delete-check JSON report against behavior.lock.json",
    "validate-lock": "validate behavior.lock.json against keelpin.lock/1 schema and optional on-disk digests",
    "draft-lock": "draft a schema-valid keelpin.lock/1 JSON to stdout (never writes inside --repo)",
    "refresh-hashes": "recompute SHA-256 digests and optionally add new pinned version(s) to stdout (never overwrites lock)",
    "init": "draft a lock and fixture scaffold without writing to the consumer repository",
    "fetch-plan": "print offline inventory gaps and pinned acquisition instructions without downloading",
    "due": "compare the declared dependency floor to locked pins without implying removal",
    "delete-check": "check workaround removability across supported versions",
    "bisect": "locate a monotonic behavior break among ordered pins",
    "scan-workarounds": "scan for unverified workaround candidates",
    "batch": "evaluate multiple consumer locks with bounded parallelism",
    "explore-removals": "search exact removal sets with an explicit experimental budget",
    "trace-removal": "compare bounded diagnostic traces without changing behavioral evidence",
    "draft-removal": "draft a source patch for review without applying it",
    "suggest-boundaries": "suggest small boundary input cases without inventing expected output",
    "doctor": "inspect available local runtimes and tools",
    "check-fixture": "precheck a trusted fixture's return contract",
}


def _import_sibling(name: str):
    return import_module(f".{name}", __package__) if __package__ else import_module(name)


def root_parser(edition: str):
    import argparse

    parser = argparse.ArgumentParser(
        prog="keelpin",
        description="Consumer-owned behavioral lockfile CLI (Python 3.11+ stdlib, standalone, zero .drift/).",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=_version(edition))
    return parser, parser.add_subparsers(dest="command", required=True)


def add_command(sub, name: str):
    return sub.add_parser(name, help=_COMMAND_HELP[name], allow_abbrev=False)


def add_evidence_commands(sub, edition: str, *, configure: bool = False) -> None:
    if configure:
        _import_sibling("keelpin_evidence").add_evidence_commands(sub, suffix="-evidence")
    else:
        for name, help_text in zip(_EVIDENCE_COMMANDS, _EVIDENCE_HELP):
            sub.add_parser(name, help=help_text, allow_abbrev=False)


def _version(edition: str) -> str:
    return f"keelpin {KEELPIN_VERSION} ({edition})"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    editions = _import_sibling("keelpin_editions")
    command = next(iter(argv[1:] if argv[:1] == ["--"] else argv), None)
    try:
        if command in _PRO_COMMANDS:
            editions.require_edition(command, "pro")
        if command in _ENTERPRISE_COMMANDS:
            editions.require_edition(command, "enterprise")
        edition = editions.active_edition()
        if argv == ["--version"]:
            from shutil import get_terminal_size

            version = _version(edition)
            # Match argparse's wrapping on narrow terminals.
            if get_terminal_size().columns >= len(version) + 2:
                print(version)
                return 0
            parser, _ = root_parser(edition)
            parser.parse_args(argv)
        if argv in (["--help"], ["-h"]):
            parser, sub = root_parser(edition)
            for name in _COMMAND_HELP:
                add_command(sub, name)
            add_evidence_commands(sub, edition)
            parser.print_help()
            return 0
        return _import_sibling("keelpin_core").run(argv, edition)
    except editions.EditionError as exc:
        sys.stderr.write(f"{exc}\n")
        return editions.EXIT_EDITION_DENIED
    except SystemExit as exc:
        return 0 if exc.code == 0 else EXIT_ERROR
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR


def __getattr__(name: str):
    if name.startswith("__"):
        raise AttributeError(name)
    # Keep the existing import surface for validators and programmatic callers.
    return getattr(_import_sibling("keelpin_core"), name)


if __name__ == "__main__":
    raise SystemExit(main())
