#!/usr/bin/env python3
"""Native Renovate/Dependabot PR check entry point (Free, stdlib-only).

Connects PR lockfile diffs (pyproject.toml, requirements*, uv.lock, poetry.lock,
package.json, package-lock.json, npm-shrinkwrap.json), job-prepared artifact
staging/cache reuse, consumer compare, and optional compound delete-check/2
while keeping outcomes strictly separated:
  - preserved (exit 0)
  - env_unavailable (exit 1; NEVER green)
  - changed (exit 2)
  - regression_confirmed (exit 2)
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any


PR_CHECK_SCHEMA = "keelpin.pr-check/1"
_AUTHORITY = {"owner_decision": None, "action_authority": "none"}
OUTCOME_PRESERVED = "preserved"
OUTCOME_CHANGED = "changed"
OUTCOME_REGRESSION_CONFIRMED = "regression_confirmed"
OUTCOME_ENV_UNAVAILABLE = "env_unavailable"
VALID_PR_OUTCOMES = (
    OUTCOME_PRESERVED,
    OUTCOME_CHANGED,
    OUTCOME_REGRESSION_CONFIRMED,
    OUTCOME_ENV_UNAVAILABLE,
)
_OUTCOME_EXIT = {
    OUTCOME_PRESERVED: 0,
    OUTCOME_ENV_UNAVAILABLE: 1,
    OUTCOME_CHANGED: 2,
    OUTCOME_REGRESSION_CONFIRMED: 2,
}
_OUTCOME_STATUS = {
    OUTCOME_PRESERVED: "preservato",
    OUTCOME_ENV_UNAVAILABLE: "non verificato",
    OUTCOME_CHANGED: "modificato",
    OUTCOME_REGRESSION_CONFIRMED: "modificato",
}


def classify_compare_outcome(report: dict[str, Any]) -> tuple[str, list[str]]:
    """Map a native keelpin.compare/1 report onto the strict 4-way PR outcome taxonomy."""
    matrix = report.get("matrix", [])
    summary = report.get("summary", {})
    overall = summary.get("overall_status")
    reasons = sorted({str(cell.get("reason", "unknown")) for cell in matrix if cell.get("status") != "preservato"})
    has_regression = any(
        cell.get("status") == "modificato" and cell.get("change_kind") == "regression"
        for cell in matrix
    )
    has_modified = any(cell.get("status") == "modificato" for cell in matrix) or overall == "modificato"
    has_unverified = (
        any(cell.get("status") == "non verificato" for cell in matrix)
        or overall == "non verificato"
        or report.get("completion_state") != "completed"
    )
    if has_regression:
        return OUTCOME_REGRESSION_CONFIRMED, reasons or ["property_regressed"]
    if has_modified:
        return OUTCOME_CHANGED, reasons or ["observation_changed"]
    if has_unverified:
        return OUTCOME_ENV_UNAVAILABLE, reasons or ["env_unavailable"]
    return OUTCOME_PRESERVED, ["property_preserved"]


def classify_removal_outcome(report: dict[str, Any]) -> tuple[str, list[str]]:
    """Map a native keelpin.delete-check/2 report onto the strict 4-way PR outcome taxonomy."""
    matrix = report.get("matrix", [])
    summary = report.get("summary", {})
    overall = summary.get("overall_status")
    check_status = summary.get("check_status", overall)
    reasons = sorted({str(cell.get("reason", "unknown")) for cell in matrix if cell.get("status") != "preservato"})
    if overall == "modificato" or any(cell.get("status") == "modificato" for cell in matrix):
        return OUTCOME_REGRESSION_CONFIRMED, reasons or ["removal_regression_confirmed"]
    if (check_status == "non verificato"
            or any(cell.get("status") == "non verificato" for cell in matrix)
            or report.get("completion_state") != "completed"):
        return OUTCOME_ENV_UNAVAILABLE, reasons or ["removal_env_unavailable"]
    return OUTCOME_PRESERVED, ["property_preserved"]


def combine_pr_outcomes(
    compare_outcome: str,
    compare_reasons: list[str],
    removal_outcome: str | None = None,
    removal_reasons: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Combine compare and optional compound removal outcomes without masking failures."""
    priority = {
        OUTCOME_REGRESSION_CONFIRMED: 3,
        OUTCOME_CHANGED: 2,
        OUTCOME_ENV_UNAVAILABLE: 1,
        OUTCOME_PRESERVED: 0,
    }
    outcome = compare_outcome
    reasons = list(compare_reasons)
    if removal_outcome is not None:
        if priority[removal_outcome] > priority[outcome]:
            outcome = removal_outcome
        if removal_reasons:
            for item in removal_reasons:
                if item not in reasons:
                    reasons.append(item)
    return outcome, reasons


def discover_staging_dirs(
    explicit_links: list[Path] | None,
    *,
    artifact_cache: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[list[Path], bool, list[str]]:
    """Collect explicit and job-prepared artifact directories without network fetches.

    Returns (existing_dirs, artifact_cache_reused, missing_requested_labels).
    """
    environ = os.environ if env is None else env
    candidates: list[tuple[Path, bool]] = []
    missing_explicit: list[str] = []

    for link in explicit_links or []:
        resolved = link.resolve()
        if resolved.is_dir():
            candidates.append((resolved, False))
        else:
            missing_explicit.append(link.name or "find-links")

    if artifact_cache is not None:
        resolved = artifact_cache.resolve()
        if resolved.is_dir():
            candidates.append((resolved, True))
        else:
            missing_explicit.append(artifact_cache.name or "artifact-cache")

    if not candidates:
        for var in ("KEELPIN_FIND_LINKS", "PIP_FIND_LINKS"):
            raw = environ.get(var, "").strip()
            if not raw:
                continue
            for part in raw.split(os.pathsep):
                part = part.strip()
                if not part:
                    continue
                path = Path(part).resolve()
                if path.is_dir():
                    candidates.append((path, True))
        runner_temp = environ.get("RUNNER_TEMP", "").strip()
        if runner_temp:
            staged = (Path(runner_temp) / "keelpin-artifacts").resolve()
            if staged.is_dir():
                candidates.append((staged, True))

    seen: set[Path] = set()
    dirs: list[Path] = []
    reused = False
    for path, from_cache in candidates:
        if path in seen:
            continue
        seen.add(path)
        dirs.append(path)
        if from_cache:
            reused = True
    return dirs, reused, missing_explicit


def discover_env_cache_dir(
    explicit_cache: Path | None,
    repo_root: Path,
    *,
    env: dict[str, str] | None = None,
) -> tuple[Path | None, bool]:
    """Select an environment cache outside --repo, reusing job cache when present."""
    environ = os.environ if env is None else env
    if explicit_cache is not None:
        resolved = explicit_cache.resolve()
        return resolved, resolved.is_dir() and any(resolved.iterdir())
    for candidate_str in (
        environ.get("KEELPIN_CACHE_DIR", "").strip(),
        str(Path(environ["RUNNER_TEMP"]) / "keelpin-cache") if environ.get("RUNNER_TEMP", "").strip() else "",
    ):
        if not candidate_str:
            continue
        candidate = Path(candidate_str).resolve()
        if candidate.is_relative_to(repo_root.resolve()):
            continue
        if candidate.is_dir():
            return candidate, any(candidate.iterdir())
    return None, False


def _has_staged_artifacts(dirs: list[Path], ecosystem: str = "unknown") -> bool:
    for directory in dirs:
        try:
            for entry in directory.iterdir():
                if not entry.is_file():
                    continue
                if ecosystem == "cli":
                    if not entry.name.startswith("."):
                        return True
                elif ecosystem == "cargo":
                    if entry.name.endswith((".crate", ".tgz", ".tar.gz")):
                        return True
                elif entry.suffix in {".whl", ".tgz", ".crate"} or entry.name.endswith(".tar.gz"):
                    return True
        except OSError:
            continue
    return False


def _build_env_unavailable_report(
    *,
    dependency: str,
    ecosystem: str,
    package_manager: str,
    base_ref: str | None,
    candidate_ref: str | None,
    base_version: str | None,
    candidate_version: str | None,
    version_source: dict[str, str | None],
    changed_lockfiles: list[str],
    reasons: list[str],
    detail: str,
    find_links_count: int,
    artifact_cache_reused: bool,
    env_cache_reused: bool,
) -> dict[str, Any]:
    return {
        "schema": PR_CHECK_SCHEMA,
        "mode": "pr-check",
        "outcome": OUTCOME_ENV_UNAVAILABLE,
        "exit_code": _OUTCOME_EXIT[OUTCOME_ENV_UNAVAILABLE],
        "completion_state": "failed",
        **_AUTHORITY,
        "scope": {
            "quantifier": "tested_cases",
            "dependency": dependency,
            "ecosystem": ecosystem,
            "package_manager": package_manager,
            "base_ref": base_ref,
            "candidate_ref": candidate_ref,
            "base_version": base_version,
            "candidate_version": candidate_version,
            "version_source": version_source,
            "changed_lockfiles": changed_lockfiles,
        },
        "staging": {
            "find_links_count": find_links_count,
            "staged_artifacts_available": False,
            "artifact_cache_reused": artifact_cache_reused,
            "env_cache_reused": env_cache_reused,
        },
        "summary": {
            "outcome": OUTCOME_ENV_UNAVAILABLE,
            "overall_status": "non verificato",
            "reasons": reasons,
            "compare_status": "non verificato",
            "removal_status": None,
            "detail": detail,
        },
        "compare": None,
        "removal": None,
        "limitations": [
            detail,
            "Missing or unverified artifacts/environments fail closed as env_unavailable (exit 1, never green).",
            "owner_decision is null and action_authority is none; this report does not authorize upgrade, merge, or deletion.",
        ],
    }


def execute_pr_check(args: argparse.Namespace, core) -> tuple[dict[str, Any], int]:
    """Execute a frictionless PR upgrade check with optional compound removal."""
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise core.KeelpinError(f"consumer repository directory not found: {repo_root}")
    if args.out is not None:
        core._assert_outside_repo(args.out, repo_root, "--out")

    find_links, artifact_cache_reused, missing_dirs = discover_staging_dirs(
        args.find_links, artifact_cache=args.artifact_cache,
    )
    cache_dir, env_cache_reused = discover_env_cache_dir(args.cache_dir, repo_root)
    if cache_dir is not None:
        core._assert_outside_repo(cache_dir, repo_root, "--cache-dir")

    # Resolve lock metadata early so env_unavailable reports stay structured and accurate.
    raw_lock = args.lock
    lock_path = raw_lock if raw_lock.is_absolute() else (repo_root / raw_lock)
    lock_data = None
    if lock_path.is_file():
        lock_data, _ = core.load_lock_file(lock_path)

    base_ref = args.base
    cand_ref = args.candidate
    if not base_ref and not cand_ref and not (args.base_version and args.candidate_version):
        base_ref, cand_ref = "HEAD^", "HEAD"

    dependency = lock_data["dependency"]["name"] if lock_data else "unknown"
    ecosystem = lock_data["ecosystem"] if lock_data else "unknown"
    package_manager = lock_data["package_manager"] if lock_data else "unknown"

    if not find_links or not _has_staged_artifacts(find_links, ecosystem):
        detail = (
            "No local pinned artifacts found in --find-links or job staging cache"
            + (f" (missing path: {', '.join(missing_dirs)})" if missing_dirs else "")
            + "; stage wheels/tarballs/crates/binaries or restore the artifact cache."
        )
        reasons = ["artifact_staging_missing"] if not find_links else ["artifact_missing"]
        report = _build_env_unavailable_report(
            dependency=dependency, ecosystem=ecosystem, package_manager=package_manager,
            base_ref=base_ref, candidate_ref=cand_ref,
            base_version=args.base_version, candidate_version=args.candidate_version,
            version_source={"base": None, "candidate": None},
            changed_lockfiles=[], reasons=reasons, detail=detail,
            find_links_count=len(find_links), artifact_cache_reused=artifact_cache_reused,
            env_cache_reused=env_cache_reused,
        )
        return report, _OUTCOME_EXIT[OUTCOME_ENV_UNAVAILABLE]

    compare_ns = SimpleNamespace(
        repo=repo_root,
        lock=args.lock,
        find_links=find_links,
        base=base_ref,
        candidate=cand_ref,
        base_version=args.base_version,
        candidate_version=args.candidate_version,
        snapshot_ref=args.snapshot_ref,
        environment=list(args.environment or []),
        repeats=args.repeats,
        timeout=args.timeout,
        cache_dir=cache_dir,
        format="json",
        json=True,
        out=None,
        force=False,
        python=args.python,
        node=args.node,
        sandbox=args.sandbox,
        _sandbox=getattr(args, "_sandbox", None),
        fixtures_dir=args.fixtures_dir,
    )
    compare_report, _compare_exit, loaded_lock = core._execute_compare_with_lock(compare_ns)
    compare_outcome, compare_reasons = classify_compare_outcome(compare_report)

    removal_report = None
    removal_outcome = None
    removal_reasons: list[str] = []
    removal_requested = bool(args.remove_set or args.removal_plan or args.without_ref)
    if removal_requested:
        removal_ns = SimpleNamespace(
            repo=repo_root,
            lock=args.lock,
            find_links=find_links,
            supported_version=list(args.supported_version or []),
            workaround=[],
            schema_version="2",
            remove_set=list(args.remove_set or []),
            removal_plan=args.removal_plan,
            without_ref=list(args.without_ref or []),
            control_version=list(args.control_version or []),
            require_activation=bool(args.require_activation),
            jobs=args.jobs,
            fail_fast=bool(args.fail_fast),
            environment=list(args.environment or []),
            snapshot_ref=args.snapshot_ref or cand_ref,
            repeats=args.repeats,
            timeout=args.timeout,
            cache_dir=cache_dir,
            format="json",
            json=True,
            out=None,
            force=False,
            python=args.python,
            node=args.node,
            sandbox=args.sandbox,
            _sandbox=getattr(args, "_sandbox", None),
            fixtures_dir=args.fixtures_dir,
        )
        removal_report, _removal_exit, _ = core._dispatch_delete_check(removal_ns)
        removal_outcome, removal_reasons = classify_removal_outcome(removal_report)

    outcome, reasons = combine_pr_outcomes(
        compare_outcome, compare_reasons, removal_outcome, removal_reasons
    )
    exit_code = _OUTCOME_EXIT[outcome]
    overall_status = _OUTCOME_STATUS[outcome]

    cmp_scope = compare_report["scope"]
    cmp_attr = compare_report.get("attribution", {})
    changed_lockfiles = sorted(set(
        cmp_attr.get("dependency_manifest_changes", []) + cmp_attr.get("lockfile_changes", [])
    ))
    limitations = list(compare_report.get("limitations", []))
    if removal_report is not None:
        for item in removal_report.get("limitations", []):
            if item not in limitations:
                limitations.append(item)

    completion = compare_report.get("completion_state", "completed")
    if removal_report is not None and removal_report.get("completion_state") != "completed":
        completion = removal_report["completion_state"]

    report = {
        "schema": PR_CHECK_SCHEMA,
        "mode": "pr-check",
        "outcome": outcome,
        "exit_code": exit_code,
        "completion_state": completion,
        **_AUTHORITY,
        "scope": {
            "quantifier": "tested_cases",
            "dependency": cmp_scope["dependency"],
            "ecosystem": cmp_scope["ecosystem"],
            "package_manager": cmp_scope["package_manager"],
            "base_ref": base_ref,
            "candidate_ref": cand_ref,
            "base_version": cmp_scope["base_version"],
            "candidate_version": cmp_scope["candidate_version"],
            "version_source": cmp_scope.get("version_source", {"base": None, "candidate": None}),
            "changed_lockfiles": changed_lockfiles,
        },
        "staging": {
            "find_links_count": len(find_links),
            "staged_artifacts_available": True,
            "artifact_cache_reused": artifact_cache_reused,
            "env_cache_reused": env_cache_reused,
        },
        "summary": {
            "outcome": outcome,
            "overall_status": overall_status,
            "reasons": reasons,
            "compare_status": compare_report["summary"]["overall_status"],
            "removal_status": removal_report["summary"]["check_status"] if removal_report else None,
        },
        "compare": compare_report,
        "removal": removal_report,
        "limitations": limitations,
    }
    return report, exit_code


def render_pr_brief(report: dict[str, Any]) -> str:
    scope = report["scope"]
    summary = report["summary"]
    staging = report["staging"]
    lines = [
        f"{report['outcome'].upper()} — pr-check ({summary['overall_status']})",
        f"Dependency: {scope['dependency']} ({scope['ecosystem']}/{scope['package_manager']})",
        f"Versions: {scope['base_version'] or '?'} -> {scope['candidate_version'] or '?'}",
        f"Reasons: {', '.join(summary['reasons']) if summary['reasons'] else 'none'}",
        f"Staging: artifact_cache_reused={staging['artifact_cache_reused']} · env_cache_reused={staging['env_cache_reused']}",
        f"completion_state: {report['completion_state']}",
        "owner_decision: null",
        "action_authority: none",
    ]
    if summary.get("removal_status") is not None:
        lines.append(f"Compound removal: {summary['removal_status']}")
    if summary.get("detail"):
        lines.append(f"Detail: {summary['detail']}")
    return "\n".join(lines) + "\n"


def render_pr_markdown(report: dict[str, Any]) -> str:
    scope = report["scope"]
    summary = report["summary"]
    staging = report["staging"]
    lines = [
        f"### Keelpin PR Check — `{report['outcome']}`",
        "",
        f"- Dependency: `{scope['dependency']}` (`{scope['ecosystem']}/{scope['package_manager']}`)",
        f"- Transition: `{scope['base_version'] or '?'}` → `{scope['candidate_version'] or '?'}`",
        f"- Overall status: `{summary['overall_status']}` (`exit {report['exit_code']}`)",
        f"- Reasons: `{', '.join(summary['reasons']) if summary['reasons'] else 'none'}`",
        f"- Artifact cache reused: `{staging['artifact_cache_reused']}` · Env cache reused: `{staging['env_cache_reused']}`",
        "- `owner_decision: null` · `action_authority: none` · `quantifier: tested_cases`",
    ]
    if summary.get("removal_status") is not None:
        lines.append(f"- Compound removal (`delete-check/2`): `{summary['removal_status']}`")
    if summary.get("detail"):
        lines.append(f"- Detail: {summary['detail']}")
    if scope.get("changed_lockfiles"):
        lines.append("- Changed manifests/lockfiles: " + ", ".join(f"`{p}`" for p in scope["changed_lockfiles"]))
    lines.append("")
    return "\n".join(lines)


def add_pr_check_command(sub, add_command, sandbox_action) -> argparse.ArgumentParser:
    pr_p = add_command(sub, "pr-check")
    pr_p.add_argument("--repo", type=Path, default=Path("."), help="consumer repository root (read-only)")
    pr_p.add_argument("--lock", type=Path, default=Path("behavior.lock.json"), help="path to behavior.lock.json")
    pr_p.add_argument("--find-links", type=Path, action="append", default=[],
                      help="local pinned artifact directory (optional if job staging cache is present)")
    pr_p.add_argument("--artifact-cache", type=Path, default=None,
                      help="pre-staged artifact cache directory prepared by the CI job")
    pr_p.add_argument("--base", help="base Git ref (default: HEAD^ when no explicit versions are passed)")
    pr_p.add_argument("--candidate", help="candidate Git ref (default: HEAD when no explicit versions are passed)")
    pr_p.add_argument("--base-version", help="optional explicit pinned base version")
    pr_p.add_argument("--candidate-version", help="optional explicit pinned candidate version")
    pr_p.add_argument("--snapshot-ref", help="optional Git commit ref for snapshot replay")
    pr_p.add_argument("--supported-version", action="append", default=[],
                      help="optional supported version(s) for compound removal (default: all pins)")
    pr_p.add_argument("--remove-set", action="append", default=[],
                      help="optional comma-separated compound removal set (delete-check/2)")
    pr_p.add_argument("--removal-plan", type=Path, help="optional removal-plan/1 JSON for compound removal")
    pr_p.add_argument("--without-ref", action="append", default=[],
                      help="optional immutable removal revision for compound removal")
    pr_p.add_argument("--control-version", action="append", default=[],
                      help="optional pinned positive-control version for compound removal")
    pr_p.add_argument("--require-activation", action="store_true",
                      help="require scoped activation witness for compound removal")
    pr_p.add_argument("--jobs", type=int, help="maximum concurrent execution nodes for compound removal")
    pr_p.add_argument("--fail-fast", action="store_true", help="stop compound removal after first regressed wave")
    pr_p.add_argument("--environment", action="append", default=[], help="filter to specific environment id(s)")
    pr_p.add_argument("--repeats", type=int, default=1, help="repeat count per fixture (default: 1)")
    pr_p.add_argument("--timeout", type=int, default=None, help="override fixture execution timeout in seconds")
    pr_p.add_argument("--cache-dir", type=Path, default=None,
                      help="optional isolated environment cache outside --repo (reused if pre-warmed)")
    pr_p.add_argument("--fixtures-dir", type=Path, help="read pinned fixtures from this directory if absent in --repo")
    pr_p.add_argument("--python", help="selected Python executable (default: current Python)")
    pr_p.add_argument("--node", help="selected Node executable (default: node on PATH)")
    pr_p.add_argument("--sandbox", choices=("auto", "local", "bwrap"), default="local", action=sandbox_action,
                      help="fixture isolation (default: local; bwrap and auto require Enterprise)")
    pr_p.add_argument("--format", choices=("brief", "md", "json"), default="brief", help="output format (default: brief)")
    pr_p.add_argument("--json", action="store_true", help="shorthand for --format json")
    pr_p.add_argument("--out", type=Path, default=None, help="explicit output file outside --repo (default: stdout)")
    pr_p.add_argument("--force", action="store_true", help="allow overwriting --out if it already exists")
    return pr_p


def cmd_pr_check(args: argparse.Namespace, core) -> int:
    report, exit_code = execute_pr_check(args, core)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        rendered = core.pretty_json(report)
    elif fmt == "md":
        rendered = render_pr_markdown(report)
    else:
        rendered = render_pr_brief(report)
    core._write_output(rendered, args.out, force=args.force)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    if __package__:
        from . import keelpin_core as core
    else:
        import keelpin_core as core
    pr_p = add_pr_check_command(sub, lambda s, n: s.add_parser(n, allow_abbrev=False), core._SandboxAction)
    pr_p.set_defaults(func=lambda a: cmd_pr_check(a, core))
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
