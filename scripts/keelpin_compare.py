"""Keelpin compare engine, native compare verifier, and draft-lock builder."""

from __future__ import annotations

import argparse
import copy
import hashlib
import os
import platform
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

if __package__:
    from . import keelpin_runtime as runtime
    from .keelpin import _import_sibling
    from .keelpin_exec import (
        _assert_outside_repo,
        _delete_pinned_path,
        _execution_map,
        _fixtures_directory,
        _inspect_runtime,
        _read_node_tarball_manifest,
        _required_fixture_path,
        _sandbox_probe,
        _snapshot_pin_digest,
        _verified_wheel_abi_error,
        _wheel_abi_error,
        classify_cell,
        prepare_isolated_cargo_env,
        prepare_isolated_cli_env,
        prepare_isolated_node_env,
        prepare_isolated_venv,
        run_cargo_fixture_once,
        run_cli_fixture_once,
        run_fixture_once,
        run_node_fixture_once,
    )
    from .keelpin_lock import (
        BWRAP_MODES,
        CARGO_ISOLATION_MODE,
        CARGO_LOCK_FILENAMES,
        CARGO_NETWORK_MODE,
        CLI_ISOLATION_MODE,
        CLI_LOCK_FILENAMES,
        CLI_NETWORK_MODE,
        COMPARE_SCHEMA,
        EXIT_ERROR,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        LOCK_SCHEMA,
        NATIVE_LOCK_FILENAMES,
        NODE_ISOLATION_MODE,
        NON_VERIFICATO_REASONS,
        NPM_LOCK_FILENAMES,
        NPM_NAME_RE,
        NPM_VERSION_RE,
        SHA256_RE,
        VALID_CHANGE_KINDS,
        VALID_REASONS,
        VALID_STATUSES,
        KeelpinError,
        _artifact_record,
        _check_exact_keys,
        _expected_lock_artifacts,
        _is_requirements_lock_rel,
        _lock_environment_artifacts,
        _runtime_limitations,
        canonical_json,
        cargo_satisfies_requires,
        check_cargo_toml_target_only_change,
        check_cli_manifest_target_only_change,
        check_package_json_target_only_change,
        check_pyproject_target_only_change,
        cli_satisfies_requires,
        compute_directory_tree_sha256,
        export_git_commit,
        find_artifact_path,
        is_safe_relative_path,
        load_lock_file,
        node_satisfies_requires,
        normalize_pep503,
        parse_and_validate_base_requirements,
        parse_exact_dependency_version_from_snapshot,
        python_satisfies_requires,
        resolve_git_commit,
        run_git,
        sha256_file,
        validate_lock_data,
    )
else:
    import keelpin_runtime as runtime
    from keelpin import _import_sibling
    from keelpin_exec import (
        _assert_outside_repo,
        _delete_pinned_path,
        _execution_map,
        _fixtures_directory,
        _inspect_runtime,
        _read_node_tarball_manifest,
        _required_fixture_path,
        _sandbox_probe,
        _snapshot_pin_digest,
        _verified_wheel_abi_error,
        _wheel_abi_error,
        classify_cell,
        prepare_isolated_cargo_env,
        prepare_isolated_cli_env,
        prepare_isolated_node_env,
        prepare_isolated_venv,
        run_cargo_fixture_once,
        run_cli_fixture_once,
        run_fixture_once,
        run_node_fixture_once,
    )
    from keelpin_lock import (
        BWRAP_MODES,
        CARGO_ISOLATION_MODE,
        CARGO_LOCK_FILENAMES,
        CARGO_NETWORK_MODE,
        CLI_ISOLATION_MODE,
        CLI_LOCK_FILENAMES,
        CLI_NETWORK_MODE,
        COMPARE_SCHEMA,
        EXIT_ERROR,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        LOCK_SCHEMA,
        NATIVE_LOCK_FILENAMES,
        NODE_ISOLATION_MODE,
        NON_VERIFICATO_REASONS,
        NPM_LOCK_FILENAMES,
        NPM_NAME_RE,
        NPM_VERSION_RE,
        SHA256_RE,
        VALID_CHANGE_KINDS,
        VALID_REASONS,
        VALID_STATUSES,
        KeelpinError,
        _artifact_record,
        _check_exact_keys,
        _expected_lock_artifacts,
        _is_requirements_lock_rel,
        _lock_environment_artifacts,
        _runtime_limitations,
        canonical_json,
        cargo_satisfies_requires,
        check_cargo_toml_target_only_change,
        check_cli_manifest_target_only_change,
        check_package_json_target_only_change,
        check_pyproject_target_only_change,
        cli_satisfies_requires,
        compute_directory_tree_sha256,
        export_git_commit,
        find_artifact_path,
        is_safe_relative_path,
        load_lock_file,
        node_satisfies_requires,
        normalize_pep503,
        parse_and_validate_base_requirements,
        parse_exact_dependency_version_from_snapshot,
        python_satisfies_requires,
        resolve_git_commit,
        run_git,
        sha256_file,
        validate_lock_data,
    )


def _core_attr(name: str, fallback: Any) -> Any:
    mod = sys.modules.get("scripts.keelpin_core") or sys.modules.get("keelpin_core")
    return getattr(mod, name, fallback) if mod is not None else fallback

def verify_compare_report(
    report: Any,
    lock: dict[str, Any],
    lock_sha256: str,
    *,
    repo_root: Path | None = None,
    find_links: list[Path] | None = None,
    fixtures_dir: Path | None = None,
) -> list[str]:
    """Native standalone verifier: checks structural, epistemic, schema-key, and digest bindings."""
    errors: list[str] = []
    top_keys = {
        "schema",
        "mode",
        "completion_state",
        "disposition",
        "owner_decision",
        "action_authority",
        "scope",
        "consumer",
        "attribution",
        "execution_manifest",
        "artifacts",
        "summary",
        "matrix",
        "limitations",
        "verifier",
    }
    if not _check_exact_keys(report, top_keys, "report", errors):
        if not isinstance(report, dict):
            return errors

    if report.get("schema") != COMPARE_SCHEMA:
        errors.append(f"unexpected report schema: {report.get('schema')!r}")
    if report.get("mode") != "compare":
        errors.append(f"unexpected mode: {report.get('mode')!r}")
    if report.get("owner_decision") is not None:
        errors.append(f"owner_decision must be null, got {report.get('owner_decision')!r}")
    if report.get("action_authority") != "none":
        errors.append(f"action_authority must be 'none', got {report.get('action_authority')!r}")
    if report.get("disposition") not in ("ephemeral", "generated"):
        errors.append(f"invalid disposition: {report.get('disposition')!r}")
    if report.get("completion_state") not in ("completed", "partial", "failed", "safely_aborted"):
        errors.append(f"invalid completion_state: {report.get('completion_state')!r}")

    scope = report.get("scope")
    if not _check_exact_keys(
        scope,
        {"quantifier", "ecosystem", "package_manager", "dependency", "base_version", "candidate_version", "environments"},
        "scope",
        errors,
    ):
        return errors
    if scope.get("quantifier") != "tested_cases":
        errors.append(f"scope.quantifier must be 'tested_cases', got {scope.get('quantifier')!r}")
    if scope.get("dependency") != lock["dependency"]["name"]:
        errors.append("scope.dependency does not match lockfile dependency.name")
    if scope.get("ecosystem") != lock["ecosystem"] or scope.get("package_manager") != lock["package_manager"]:
        errors.append("scope ecosystem/package_manager mismatch with lockfile")

    consumer = report.get("consumer")
    _check_exact_keys(
        consumer,
        {"snapshot_kind", "base_snapshot", "candidate_snapshot", "lock_path", "lock_source", "lock_sha256"},
        "consumer",
        errors,
    )
    if isinstance(consumer, dict):
        if consumer.get("lock_sha256") != lock_sha256:
            errors.append(
                f"consumer.lock_sha256 mismatch: report={consumer.get('lock_sha256')!r}, actual={lock_sha256!r}"
            )
        if consumer.get("snapshot_kind") not in ("git_commit", "directory_tree"):
            errors.append(f"consumer.snapshot_kind invalid: {consumer.get('snapshot_kind')!r}")
        if consumer.get("lock_source") not in ("candidate_commit", "base_commit", "working_tree", "external_file"):
            errors.append(f"consumer.lock_source invalid: {consumer.get('lock_source')!r}")

    attribution = report.get("attribution")
    _check_exact_keys(
        attribution,
        {"clean", "dependency_manifest_changes", "lockfile_changes", "non_dependency_changes"},
        "attribution",
        errors,
    )
    if isinstance(attribution, dict):
        attribution_clean = bool(attribution.get("clean"))
        if attribution_clean and attribution.get("non_dependency_changes"):
            errors.append("attribution.clean cannot be true when non_dependency_changes is non-empty")
    else:
        attribution_clean = False

    eco = lock["ecosystem"]
    runtime_fields = {
        "node": {"node_version", "npm_version"},
        "cargo": {"cargo_version", "rustc_version"},
        "cli": {"runtime_version", "package_manager_version"},
    }.get(eco, {"python_version", "pip_version"})
    execution_manifest = report.get("execution_manifest")
    manifest_ok = _check_exact_keys(
        execution_manifest,
        runtime_fields | {"platform", "isolation_mode", "network_access", "repeats", "cache_used"},
        "execution_manifest",
        errors,
    )
    modes = (execution_manifest["isolation_mode"], execution_manifest["network_access"]) if manifest_ok else ()
    if any(value in BWRAP_MODES for value in modes) and modes != BWRAP_MODES:
        errors.append("execution_manifest has inconsistent bwrap isolation and network modes")
    if eco == "node":
        if manifest_ok:
            if not all(isinstance(execution_manifest[k], str) and NPM_VERSION_RE.fullmatch(execution_manifest[k])
                       for k in runtime_fields):
                errors.append("execution_manifest requires exact Node and npm versions")
            if modes not in (BWRAP_MODES, (NODE_ISOLATION_MODE, "blocked_in_runner_not_os_sandbox")):
                errors.append("execution_manifest isolation and network modes do not match the node/npm adapter")
            if (type(execution_manifest["repeats"]) is not int or execution_manifest["repeats"] < 1
                    or type(execution_manifest["cache_used"]) is not bool
                    or not isinstance(execution_manifest["platform"], str) or not execution_manifest["platform"]):
                errors.append("execution_manifest repeats, cache_used or platform is invalid")
    elif eco in ("cargo", "cli") and manifest_ok:
        expected_pair = (CARGO_ISOLATION_MODE, CARGO_NETWORK_MODE) if eco == "cargo" else (CLI_ISOLATION_MODE, CLI_NETWORK_MODE)
        if modes not in (BWRAP_MODES, expected_pair):
            errors.append(f"execution_manifest isolation and network modes do not match the {eco} adapter")
        if (type(execution_manifest["repeats"]) is not int or execution_manifest["repeats"] < 1
                or type(execution_manifest["cache_used"]) is not bool
                or not isinstance(execution_manifest["platform"], str) or not execution_manifest["platform"]):
            errors.append("execution_manifest repeats, cache_used or platform is invalid")
    bwrap = isinstance(execution_manifest, dict) and execution_manifest.get("isolation_mode") == BWRAP_MODES[0]
    _check_exact_keys(report.get("verifier"), {"checked", "ok", "errors"}, "verifier", errors)

    selected_envs_list = scope.get("environments", [])
    selected_envs = set(selected_envs_list)
    base_version = str(scope.get("base_version", ""))
    cand_version = str(scope.get("candidate_version", ""))

    # Hole A fix: bind artifacts[] strictly to lock["pinned_versions"] and lock["environments"]
    expected_arts = _expected_lock_artifacts(lock, base_version, cand_version, sorted(selected_envs))
    unpinned_cli_sha = eco == "cli" and any(exp_fn is not None and exp_sha is None for exp_fn, exp_sha in expected_arts.values())
    if bwrap or eco in ("node", "cargo", "cli"):
        limitations = report.get("limitations")
        if (not isinstance(limitations, list) or not all(isinstance(limit, str) for limit in limitations)
                or not set(_runtime_limitations(eco, bwrap=bwrap, unpinned_cli_sha=unpinned_cli_sha)) <= set(limitations)):
            errors.append("limitations must state the tested scope, isolation boundary and lack of authority")
    target_sha_lookup: dict[tuple[str, str], str | None] = {}
    target_actual_lookup: dict[tuple[str, str], str | None] = {}
    for (e_id, side, role, _pkg, _ver, _location), (_fn, exp_sha) in expected_arts.items():
        if role == "target":
            target_sha_lookup[(side, e_id)] = exp_sha

    report_artifacts = report.get("artifacts")
    verified_art_keys = set()
    if not isinstance(report_artifacts, list) or not report_artifacts:
        errors.append("artifacts must be a non-empty array matching lock pinned_versions")
    else:
        seen_art_keys = set()
        for aidx, art in enumerate(report_artifacts):
            ap = f"artifacts[{aidx}]"
            if not _check_exact_keys(
                art,
                {"side", "role", "package", "version", "environment", "filename", "expected_sha256", "actual_sha256", "verified"}
                | ({"install_path"} if isinstance(art, dict) and "install_path" in art else set()),
                ap,
                errors,
            ):
                continue
            if "install_path" in art and (
                not isinstance(art["install_path"], str)
                or not _import_sibling("keelpin_native_locks").is_safe_node_install_path(art["install_path"])
            ):
                errors.append(f"{ap}: invalid install_path")
                continue
            akey = (art["environment"], art["side"], art["role"], art["package"], art["version"],
                    art.get("install_path", ""))
            if akey in seen_art_keys:
                errors.append(f"{ap}: duplicate artifact record {akey}")
                continue
            seen_art_keys.add(akey)
            if akey not in expected_arts:
                errors.append(f"{ap}: artifact {akey} not declared in lock for scope")
                continue
            exp_fn, exp_sha = expected_arts[akey]
            if art["filename"] != exp_fn or art["expected_sha256"] != exp_sha:
                errors.append(
                    f"{ap}: filename/expected_sha256 mismatch with lock (got {art['filename']}/{art['expected_sha256']}, lock has {exp_fn}/{exp_sha})"
                )
            optional_sha = eco == "cli" and exp_sha is None
            actual_ok = isinstance(art["actual_sha256"], str) and SHA256_RE.fullmatch(art["actual_sha256"]) is not None
            if art["verified"]:
                if optional_sha:
                    if not art["filename"] or not actual_ok:
                        errors.append(f"{ap}: verified CLI artifact must record actual_sha256")
                elif not art["filename"] or not art["expected_sha256"] or art["actual_sha256"] != art["expected_sha256"]:
                    errors.append(f"{ap}: verified artifact must have actual_sha256 == expected_sha256")
            if art["verified"] is True and exp_fn and ((optional_sha and actual_ok) or (exp_sha and art["actual_sha256"] == exp_sha)):
                verified_art_keys.add(akey)
                if art["role"] == "target":
                    target_actual_lookup[(art["side"], art["environment"])] = art["actual_sha256"]
            if find_links is not None and art["verified"] and art["filename"]:
                ap_disk = find_artifact_path(find_links, art["filename"])
                if ap_disk is None:
                    errors.append(f"{ap}: marked verified but missing in find-links: {art['filename']}")
                else:
                    disk_sha = sha256_file(ap_disk)
                    ref_sha = art["actual_sha256"] if optional_sha else art["expected_sha256"]
                    if disk_sha != ref_sha:
                        kind = {"node": "tarball", "cargo": "crate", "cli": "binary"}.get(eco, "wheel")
                        errors.append(f"{ap}: {kind} digest mismatch on disk: {art['filename']}")
        missing_arts = sorted(set(expected_arts.keys()) - seen_art_keys)
        if missing_arts:
            errors.append(f"artifacts missing expected lock entries: {missing_arts}")

    verified_side_envs = set(target_sha_lookup) - {
        (side, env_id) for env_id, side, *_ in expected_arts.keys() - verified_art_keys
    }

    expected_cells: dict[tuple[str, str], dict[str, Any]] = {}
    for prop in lock["properties"]:
        for env_id in prop["environments"]:
            if env_id in selected_envs:
                expected_cells[(prop["id"], env_id)] = prop

    matrix = report.get("matrix")
    if not isinstance(matrix, list) or not matrix:
        errors.append("matrix must be a non-empty list")
        return errors

    seen_cells: set[tuple[str, str]] = set()
    counts = {"preservato": 0, "modificato": 0, "non verificato": 0}
    prev_key: tuple[str, str] | None = None

    for idx, row in enumerate(matrix):
        prefix = f"matrix[{idx}]"
        if not _check_exact_keys(
            row,
            {"property_id", "environment", "observable", "comparison_mode", "status", "change_kind", "reason", "fixture", "base", "candidate"},
            prefix,
            errors,
        ):
            continue
        pid = row["property_id"]
        eid = row["environment"]
        key = (str(pid), str(eid))
        if prev_key is not None and key < prev_key:
            errors.append(f"{prefix} is not in canonical sorted (property_id, environment) order")
        prev_key = key
        if key in seen_cells:
            errors.append(f"duplicate matrix cell {key}")
            continue
        seen_cells.add(key)

        prop = expected_cells.get(key)
        if prop is None:
            errors.append(f"{prefix} cell {key} is not declared in lock for selected environments")
            continue

        if row["observable"] != prop["observable"]:
            errors.append(f"{prefix}.observable does not match lockfile")
        if row["comparison_mode"] != prop["comparison"]["mode"]:
            errors.append(f"{prefix}.comparison_mode does not match lockfile")

        status = row["status"]
        ck = row["change_kind"]
        reason = row["reason"]
        if status not in VALID_STATUSES:
            errors.append(f"{prefix}.status invalid: {status!r}")
            continue
        counts[status] += 1
        if ck not in VALID_CHANGE_KINDS:
            errors.append(f"{prefix}.change_kind invalid: {ck!r}")
        if reason not in VALID_REASONS:
            errors.append(f"{prefix}.reason invalid: {reason!r}")

        fix = row["fixture"]
        base = row["base"]
        cand = row["candidate"]
        _check_exact_keys(fix, {"path", "expected_sha256", "actual_sha256", "verified"}, f"{prefix}.fixture", errors)
        _check_exact_keys(base, {"version", "artifact_sha256", "executed", "holds", "observed", "detail"}, f"{prefix}.base", errors)
        _check_exact_keys(cand, {"version", "artifact_sha256", "executed", "holds", "observed", "detail"}, f"{prefix}.candidate", errors)
        if not (isinstance(fix, dict) and isinstance(base, dict) and isinstance(cand, dict)):
            continue

        if fix.get("path") != prop["fixture"]["path"] or fix.get("expected_sha256") != prop["fixture"]["sha256"]:
            errors.append(f"{prefix}.fixture metadata does not match lockfile")
        if fix.get("verified") and fix.get("actual_sha256") != fix.get("expected_sha256"):
            errors.append(f"{prefix}.fixture verified=true requires actual_sha256 == expected_sha256")

        if base.get("version") != base_version or cand.get("version") != cand_version:
            errors.append(f"{prefix}: base/candidate versions must match scope")

        # Hole A fix: bind matrix side artifact_sha256 to lock pinned target digest
        exp_base_sha = target_sha_lookup.get(("base", eid))
        if exp_base_sha is None and eco == "cli":
            exp_base_sha = target_actual_lookup.get(("base", eid))
        exp_cand_sha = target_sha_lookup.get(("candidate", eid))
        if exp_cand_sha is None and eco == "cli":
            exp_cand_sha = target_actual_lookup.get(("candidate", eid))
        if base.get("executed") and base.get("artifact_sha256") != exp_base_sha:
            errors.append(f"{prefix}.base.artifact_sha256 does not match lockfile target pin")
        if cand.get("executed") and cand.get("artifact_sha256") != exp_cand_sha:
            errors.append(f"{prefix}.candidate.artifact_sha256 does not match lockfile target pin")

        # Non-promotion & Hole B semantic coherence invariants
        if not attribution_clean and status != "non verificato":
            errors.append(f"{prefix}: cannot promote status {status!r} when attribution.clean is false")
        if status in ("preservato", "modificato"):
            for side in ("base", "candidate"):
                if (side, eid) not in verified_side_envs:
                    errors.append(f"{prefix}: {side}/{eid} has unverified artifacts for conclusive status {status!r}")

        comp = prop["comparison"]
        comp_mode = comp["mode"]
        same_obs = canonical_json(base.get("observed")) == canonical_json(cand.get("observed"))

        # Check exact_match holds consistency whenever executed
        if comp_mode == "exact_match" and status in ("preservato", "modificato"):
            exp_val = comp["expected"]
            if base.get("executed") and isinstance(base.get("holds"), bool):
                if base["holds"] != (canonical_json(base.get("observed")) == canonical_json(exp_val)):
                    errors.append(f"{prefix}.base.holds contradicts exact_match comparison.expected")
            if cand.get("executed") and isinstance(cand.get("holds"), bool) and reason != "candidate_raised_exception":
                if cand["holds"] != (canonical_json(cand.get("observed")) == canonical_json(exp_val)):
                    errors.append(f"{prefix}.candidate.holds contradicts exact_match comparison.expected")

        if status == "preservato":
            if not fix.get("verified"):
                errors.append(f"{prefix}: cannot be 'preservato' with unverified fixture")
            if not (base.get("executed") is True and cand.get("executed") is True):
                errors.append(f"{prefix}: cannot be 'preservato' unless both sides executed")
            if base.get("holds") is not True or cand.get("holds") is not True:
                errors.append(f"{prefix}: cannot be 'preservato' unless holds==True on both sides")
            if ck != "none":
                errors.append(f"{prefix}: 'preservato' must have change_kind='none'")
            if reason == "property_preserved":
                if not same_obs:
                    errors.append(f"{prefix}: 'property_preserved' requires base.observed == candidate.observed")
            elif reason == "property_preserved_within_predicate":
                if not (comp_mode == "predicate" and comp.get("allow_observation_drift") is True):
                    errors.append(f"{prefix}: 'property_preserved_within_predicate' requires predicate mode with allow_observation_drift=true")
            else:
                errors.append(f"{prefix}: invalid reason {reason!r} for 'preservato'")
        elif status == "modificato":
            if not fix.get("verified"):
                errors.append(f"{prefix}: cannot be 'modificato' with unverified fixture")
            if not (base.get("executed") is True and cand.get("executed") is True):
                errors.append(f"{prefix}: cannot be 'modificato' unless both sides executed")
            if ck == "none":
                errors.append(f"{prefix}: 'modificato' must declare a non-'none' change_kind")
            b_h, c_h = base.get("holds"), cand.get("holds")
            if (ck, reason) == ("regression", "property_regressed"):
                if not (b_h is True and c_h is False):
                    errors.append(f"{prefix}: property_regressed requires base.holds=true and candidate.holds=false")
            elif (ck, reason) == ("regression", "candidate_raised_exception"):
                if not (b_h is True and c_h is False and isinstance(cand.get("observed"), dict) and "exception_type" in cand["observed"]):
                    errors.append(f"{prefix}: regression/candidate_raised_exception inconsistent with holds/observed")
            elif (ck, reason) == ("improvement", "property_now_satisfied"):
                if not (b_h is False and c_h is True):
                    errors.append(f"{prefix}: property_now_satisfied requires base.holds=false and candidate.holds=true")
            elif (ck, reason) == ("behavioral_shift", "observation_changed"):
                if not (comp_mode == "equal_observation" and b_h is True and c_h is True and not same_obs):
                    errors.append(f"{prefix}: observation_changed requires equal_observation with differing observed values")
            elif (ck, reason) == ("behavioral_shift", "observation_changed_while_predicate_held"):
                if not (comp_mode == "predicate" and b_h is True and c_h is True and not same_obs):
                    errors.append(f"{prefix}: observation_changed_while_predicate_held inconsistent with mode/holds/observed")
            elif (ck, reason) == ("changed_while_unsatisfied", "observation_changed_baseline_unsatisfied"):
                if not (b_h is False and c_h is False and not same_obs):
                    errors.append(f"{prefix}: observation_changed_baseline_unsatisfied requires both holds=false and differing observed")
            elif (ck, reason) == ("changed_while_unsatisfied", "candidate_raised_exception"):
                if not (b_h is False and c_h is False and isinstance(cand.get("observed"), dict) and "exception_type" in cand["observed"]):
                    errors.append(f"{prefix}: changed_while_unsatisfied/candidate_raised_exception inconsistent with holds/observed")
            else:
                errors.append(f"{prefix}: invalid (change_kind, reason) pair ({ck!r}, {reason!r}) for 'modificato'")
        elif status == "non verificato":
            if ck != "none":
                errors.append(f"{prefix}: 'non verificato' must have change_kind='none'")
            if reason not in NON_VERIFICATO_REASONS:
                errors.append(f"{prefix}: invalid reason {reason!r} for 'non verificato'")

        # Hole D fix: re-verify fixtures from immutable Git snapshot when snapshot_kind == git_commit
        if (repo_root is not None or fixtures_dir is not None) and fix.get("verified"):
            snap_kind = consumer.get("snapshot_kind") if isinstance(consumer, dict) else None
            snapshot = consumer.get("base_snapshot", "") if snap_kind == "git_commit" else None
            relative = prop["fixture"]["path"]
            if _snapshot_pin_digest(repo_root, snapshot, relative, fixtures_dir) != prop["fixture"]["sha256"]:
                errors.append(f"{prefix}: verified fixture missing or digest mismatch: {relative}")

    missing_cells = sorted(set(expected_cells.keys()) - seen_cells)
    if missing_cells:
        errors.append(f"matrix is missing declared cells: {missing_cells}")

    summary = report.get("summary")
    if _check_exact_keys(summary, {"overall_status", "total_cells", "counts"}, "summary", errors):
        _check_exact_keys(summary.get("counts"), {"preservato", "modificato", "non verificato"}, "summary.counts", errors)
        if summary.get("total_cells") != len(matrix):
            errors.append("summary.total_cells does not match matrix length")
        if summary.get("counts") != counts:
            errors.append(f"summary.counts mismatch: report={summary.get('counts')}, computed={counts}")
        expected_overall = (
            "modificato"
            if counts["modificato"] > 0
            else "non verificato"
            if counts["non verificato"] > 0
            else "preservato"
        )
        if summary.get("overall_status") != expected_overall:
            errors.append(
                f"summary.overall_status mismatch: report={summary.get('overall_status')!r}, expected={expected_overall!r}"
            )

    # Hole C fix: completion_state must be coherent with cell statuses
    expected_completion = (
        "completed"
        if counts["non verificato"] == 0
        else "partial"
        if (counts["preservato"] + counts["modificato"]) > 0
        else "safely_aborted"
    )
    if report.get("completion_state") != expected_completion:
        errors.append(
            f"completion_state mismatch: report={report.get('completion_state')!r}, expected={expected_completion!r}"
        )

    return errors

def _strip_pinned_versions(lock_data: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(lock_data)
    out.pop("pinned_versions", None)
    return out


def _execute_compare_with_lock(args: argparse.Namespace) -> tuple[dict[str, Any], int, dict[str, Any]]:
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise KeelpinError(f"consumer repository directory not found: {repo_root}")

    if args.out is not None:
        _assert_outside_repo(args.out, repo_root, "--out")

    cache_dir: Path | None = None
    if args.cache_dir is not None:
        _assert_outside_repo(args.cache_dir, repo_root, "--cache-dir")
        cache_dir = args.cache_dir.resolve()

    find_links = [p.resolve() for p in args.find_links]
    for fl in find_links:
        if not fl.is_dir():
            raise KeelpinError(f"--find-links directory not found: {fl}")

    git_mode = bool(args.base or args.candidate)
    if git_mode and (not args.base or not args.candidate):
        raise KeelpinError("--base and --candidate must be supplied together")
    if not git_mode and (not args.base_version or not args.candidate_version):
        raise KeelpinError(
            "supply either (--base <git-ref> --candidate <git-ref>) or (--base-version <ver> --candidate-version <ver>)"
        )

    if args.repeats < 1:
        raise KeelpinError("--repeats must be >= 1")
    if args.timeout is not None and args.timeout < 1:
        raise KeelpinError("--timeout must be >= 1")

    raw_lock_arg: Path = args.lock
    lock_is_repo_relative: bool
    if not raw_lock_arg.is_absolute():
        lock_is_repo_relative = True
        lock_rel = Path(raw_lock_arg.as_posix()).as_posix()
        if not is_safe_relative_path(lock_rel):
            lock_abs = (repo_root / raw_lock_arg).resolve()
            if lock_abs.is_relative_to(repo_root):
                lock_rel = lock_abs.relative_to(repo_root).as_posix()
            else:
                lock_is_repo_relative = False
                lock_rel = lock_abs.name
    else:
        lock_abs = raw_lock_arg.resolve()
        if lock_abs.is_relative_to(repo_root):
            lock_is_repo_relative = True
            lock_rel = lock_abs.relative_to(repo_root).as_posix()
        else:
            lock_is_repo_relative = False
            lock_rel = lock_abs.name

    fixtures_dir = _fixtures_directory(args)
    sandbox = getattr(args, "_sandbox", None) or _sandbox_probe(args.sandbox)

    scratch_parent = Path(tempfile.gettempdir()).resolve()
    _assert_outside_repo(scratch_parent, repo_root, "scratch directory")
    with tempfile.TemporaryDirectory(prefix="keelpin_tmp_", dir=scratch_parent) as tmp_str:
        scratch = Path(tmp_str)
        os.chmod(scratch, 0o700)

        consumer_stage = scratch / "consumer_snapshot"
        dependency_manifest_changes: list[str] = []
        lockfile_changes: list[str] = []
        non_dependency_changes: list[str] = []

        if git_mode:
            base_sha = resolve_git_commit(repo_root, args.base)
            cand_sha = resolve_git_commit(repo_root, args.candidate)
            snapshot_kind = "git_commit"
            base_snapshot_id = base_sha
            cand_snapshot_id = cand_sha

            base_export = scratch / "git_base"
            cand_export = scratch / "git_candidate"
            export_git_commit(repo_root, base_sha, base_export)
            export_git_commit(repo_root, cand_sha, cand_export)
            shutil.copytree(base_export, consumer_stage, symlinks=True)

            # P1 #3 fix: load lockfile from immutable commit (candidate first, fallback base) unless external
            if lock_is_repo_relative:
                cand_lock_file = cand_export / lock_rel
                base_lock_file = base_export / lock_rel
                if cand_lock_file.is_file():
                    lock, lock_sha256 = load_lock_file(cand_lock_file)
                    lock_source = "candidate_commit"
                elif base_lock_file.is_file():
                    lock, lock_sha256 = load_lock_file(base_lock_file)
                    lock_source = "base_commit"
                else:
                    raise KeelpinError(f"lockfile {lock_rel!r} not found in candidate ({cand_sha[:12]}) or base ({base_sha[:12]}) commits")
            else:
                ext_lock_path = raw_lock_arg.resolve()
                if args.out is not None and args.out.resolve() == ext_lock_path:
                    raise KeelpinError("refusing to write report output over the lockfile")
                lock, lock_sha256 = load_lock_file(ext_lock_path)
                lock_source = "external_file"

            dep_name = lock["dependency"]["name"]
            eco = lock["ecosystem"]
            node = eco == "node"
            manifest_rel = lock["dependency"]["manifest"]
            manifest_parent = Path(manifest_rel).parent
            native_lock_set = {
                "node": NPM_LOCK_FILENAMES,
                "cargo": CARGO_LOCK_FILENAMES,
                "cli": CLI_LOCK_FILENAMES,
            }.get(eco, NATIVE_LOCK_FILENAMES)
            allowed_native_locks = {
                (manifest_parent / name).as_posix() if str(manifest_parent) != "." else name
                for name in native_lock_set
            }

            diff_res = run_git(repo_root, ["diff", "--name-only", base_sha, cand_sha])
            if diff_res.returncode != 0:
                raise KeelpinError(f"git diff failed: {diff_res.stderr.strip()}")
            changed = sorted(line.strip() for line in diff_res.stdout.splitlines() if line.strip())

            for rel_p in changed:
                if rel_p == manifest_rel:
                    dependency_manifest_changes.append(rel_p)
                    if eco == "node":
                        non_dependency_changes.extend(check_package_json_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        ))
                    elif eco == "cargo":
                        non_dependency_changes.extend(check_cargo_toml_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        ))
                    elif eco == "cli":
                        non_dependency_changes.extend(check_cli_manifest_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        ))
                    elif Path(manifest_rel).name.lower() == "pyproject.toml":
                        extra_manifest_diffs = check_pyproject_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        )
                        non_dependency_changes.extend(extra_manifest_diffs)
                elif rel_p in allowed_native_locks or (eco == "python" and _is_requirements_lock_rel(rel_p, manifest_parent)):
                    dependency_manifest_changes.append(rel_p)
                elif lock_is_repo_relative and rel_p == lock_rel:
                    # Allow behavior.lock.json updates in bump commit ONLY when non-pin lock sections are unchanged
                    base_lf = base_export / lock_rel
                    cand_lf = cand_export / lock_rel
                    if base_lf.is_file() and cand_lf.is_file():
                        try:
                            base_lock_data, _ = load_lock_file(base_lf)
                            cand_lock_data, _ = load_lock_file(cand_lf)
                            if _strip_pinned_versions(base_lock_data) == _strip_pinned_versions(cand_lock_data):
                                lockfile_changes.append(rel_p)
                            else:
                                non_dependency_changes.append(f"{rel_p}:non_pin_change")
                        except KeelpinError:
                            non_dependency_changes.append(f"{rel_p}:invalid_base_lock")
                    elif cand_lf.is_file():
                        lockfile_changes.append(rel_p)
                    else:
                        non_dependency_changes.append(rel_p)
                else:
                    non_dependency_changes.append(rel_p)

            if eco == "node":
                base_version, _ = parse_exact_dependency_version_from_snapshot(
                    base_export, manifest_rel, dep_name, ecosystem="node", changed_paths=changed
                )
                cand_version, _ = parse_exact_dependency_version_from_snapshot(
                    cand_export, manifest_rel, dep_name, ecosystem="node", changed_paths=changed
                )
                if not base_version or not cand_version:
                    raise KeelpinError(
                        f"both committed {manifest_rel} or npm lockfile snapshots must exactly pin {dep_name!r}"
                    )
                if ((args.base_version and args.base_version != base_version)
                        or (args.candidate_version and args.candidate_version != cand_version)):
                    raise KeelpinError("explicit versions do not match exact committed npm pins")
            else:
                detected_base, _ = parse_exact_dependency_version_from_snapshot(
                    base_export, manifest_rel, dep_name, ecosystem=eco, changed_paths=changed
                )
                detected_cand, _ = parse_exact_dependency_version_from_snapshot(
                    cand_export, manifest_rel, dep_name, ecosystem=eco, changed_paths=changed
                )
                base_version = args.base_version or detected_base
                cand_version = args.candidate_version or detected_cand
            if not base_version:
                raise KeelpinError(
                    f"unable to determine exact ==version for {dep_name!r} in base {manifest_rel} or native lock; pass --base-version explicitly"
                )
            if not cand_version:
                raise KeelpinError(
                    f"unable to determine exact ==version for {dep_name!r} in candidate {manifest_rel} or native lock; pass --candidate-version explicitly"
                )
        else:
            base_version = args.base_version
            cand_version = args.candidate_version
            if args.snapshot_ref:
                snap_sha = resolve_git_commit(repo_root, args.snapshot_ref)
                snapshot_kind = "git_commit"
                base_snapshot_id = snap_sha
                cand_snapshot_id = snap_sha
                export_git_commit(repo_root, snap_sha, consumer_stage)
                if lock_is_repo_relative:
                    lock, lock_sha256 = load_lock_file(consumer_stage / lock_rel)
                    lock_source = "base_commit"
                else:
                    ext_lock_path = raw_lock_arg.resolve()
                    if args.out is not None and args.out.resolve() == ext_lock_path:
                        raise KeelpinError("refusing to write report output over the lockfile")
                    lock, lock_sha256 = load_lock_file(ext_lock_path)
                    lock_source = "external_file"
            else:
                snapshot_kind = "directory_tree"
                lock_disk = (repo_root / raw_lock_arg).resolve() if not raw_lock_arg.is_absolute() else raw_lock_arg.resolve()
                if args.out is not None and args.out.resolve() == lock_disk:
                    raise KeelpinError("refusing to write report output over the lockfile")
                lock, lock_sha256 = load_lock_file(lock_disk)
                node = lock["ecosystem"] == "node"
                tree_sha = compute_directory_tree_sha256(repo_root, node=node)
                base_snapshot_id = tree_sha
                cand_snapshot_id = tree_sha
                shutil.copytree(
                    repo_root,
                    consumer_stage,
                    symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "*.pyo", ".venv",
                                                  *(("node_modules",) if node else ())),
                )
                lock_source = "working_tree" if lock_is_repo_relative else "external_file"

            dep_name = lock["dependency"]["name"]

        eco = lock["ecosystem"]
        node = eco == "node"
        cargo = eco == "cargo"
        cli_eco = eco == "cli"
        info = _inspect_runtime(args, eco)
        if node:
            runtime_version, manager_version = info["node_version"], info["npm_version"] or "unavailable"
            requires_key, artifact_kind = "node_requires", "tarball"
        elif cargo:
            runtime_version, manager_version = info["cargo_version"], info["rustc_version"] or "unavailable"
            requires_key, artifact_kind = "cargo_requires", "crate"
        elif cli_eco:
            runtime_version, manager_version = info["cli_runtime_version"], "cli"
            requires_key, artifact_kind = "cli_requires", "binary"
        else:
            runtime_version, manager_version = info["version_str"], info["pip_version"] or "unavailable"
            requires_key, artifact_kind = "python_requires", "wheel"
        plat_str = f"{info['platform']}-{info.get('machine', platform.machine())}"
        runner_script = scratch / ("runner.mjs" if node else "runner.py")
        runner_script.write_text(runtime.NODE_RUNNER_CODE if node else runtime.PYTHON_RUNNER_CODE, encoding="utf-8")
        if node:
            run_once = _core_attr("run_node_fixture_once", run_node_fixture_once)
        elif cargo:
            run_once = _core_attr("run_cargo_fixture_once", run_cargo_fixture_once)
        elif cli_eco:
            run_once = _core_attr("run_cli_fixture_once", run_cli_fixture_once)
        else:
            run_once = _core_attr("run_fixture_once", run_fixture_once)

        declared_envs = {e["id"]: e for e in lock["environments"]}
        if args.environment:
            unknown = [e for e in args.environment if e not in declared_envs]
            if unknown:
                raise KeelpinError(f"unknown --environment id(s): {', '.join(unknown)}")
            selected_envs = sorted(set(args.environment))
        else:
            selected_envs = sorted(declared_envs.keys())

        attribution_clean = len(non_dependency_changes) == 0

        artifact_records: list[dict[str, Any]] = []
        venv_specs: list[tuple[str, str, str, dict[str, Any]]] = []
        venv_cache: dict[tuple[str, str, str], dict[str, Any]] = {}
        any_cache_used = False

        for env_id in selected_envs:
            env_cfg = declared_envs[env_id]
            if node:
                req_ok = node_satisfies_requires(runtime_version, env_cfg[requires_key])
            elif cargo:
                req_ok = cargo_satisfies_requires(runtime_version if info.get("available") else None, env_cfg[requires_key])
            elif cli_eco:
                req_ok = cli_satisfies_requires(info["version_tuple"], env_cfg[requires_key])
            else:
                req_ok = python_satisfies_requires(info["version_tuple"], env_cfg[requires_key])
            env_compat = env_cfg["platform"] in ("any", info["platform"]) and req_ok

            # Check optional base_requirements pinned file inside immutable consumer_stage
            base_req_lines: list[str] = []
            base_req_sha_for_cache = ""
            base_req_err_reason: str | None = None
            base_req_err_detail: str | None = None
            if "base_requirements" in env_cfg:
                br_cfg = env_cfg["base_requirements"]
                br_path = consumer_stage / br_cfg["path"]
                if not br_path.is_file():
                    base_req_err_reason = "base_requirements_missing"
                    base_req_err_detail = f"base_requirements file not found: {br_cfg['path']}"
                else:
                    actual_br_sha = sha256_file(br_path)
                    if actual_br_sha != br_cfg["sha256"]:
                        base_req_err_reason = "base_requirements_digest_mismatch"
                        base_req_err_detail = f"base_requirements SHA-256 mismatch: {br_cfg['path']}"
                    else:
                        ok_br, parsed_lines, err_br = parse_and_validate_base_requirements(br_path, dep_name)
                        if not ok_br:
                            base_req_err_reason = "env_setup_failed"
                            base_req_err_detail = err_br
                        else:
                            base_req_lines = parsed_lines
                            base_req_sha_for_cache = actual_br_sha

            for side, ver in (("base", base_version), ("candidate", cand_version)):
                items = _lock_environment_artifacts(lock, ver, env_cfg)
                records = [
                    _artifact_record(role, pkg, version, env_id, fn, sha, location, find_links,
                                     optional_sha256=cli_eco, side=side)
                    for role, pkg, version, fn, sha, location in items
                ]
                artifact_records.extend(records)
                if records[0]["filename"] is None:
                    venv_cache[(side, ver, env_id)] = {
                        "ready": False,
                        "reason": "version_not_pinned",
                        "detail": f"version {ver!r} not pinned for environment {env_id!r}",
                        "artifact_sha256": None,
                    }
                    continue

                side_failure_reason: str | None = None
                side_failure_detail: str | None = None
                target_actual_sha = records[0]["actual_sha256"]
                for record in records:
                    filename = record["filename"]
                    if not record["verified"]:
                        if record["actual_sha256"] is None:
                            side_failure_reason = "artifact_missing"
                            side_failure_detail = f"{artifact_kind} {filename} not found in --find-links"
                        else:
                            side_failure_reason = "artifact_digest_mismatch"
                            side_failure_detail = f"{artifact_kind} SHA-256 mismatch for {filename}"
                        break
                if eco == "python" and (detail := _verified_wheel_abi_error(records, info)):
                    side_failure_reason, side_failure_detail = "artifact_abi_incompatible", detail

                if side_failure_reason is not None:
                    venv_cache[(side, ver, env_id)] = {
                        "ready": False,
                        "reason": side_failure_reason,
                        "detail": side_failure_detail,
                        "artifact_sha256": target_actual_sha,
                    }
                    continue

                if base_req_err_reason is not None:
                    venv_cache[(side, ver, env_id)] = {
                        "ready": False,
                        "reason": base_req_err_reason,
                        "detail": base_req_err_detail,
                        "artifact_sha256": target_actual_sha,
                    }
                    continue

                if not attribution_clean:
                    venv_cache[(side, ver, env_id)] = {
                        "ready": False,
                        "reason": "unattributable_consumer_change",
                        "detail": "non-dependency files changed between base and candidate snapshots",
                        "artifact_sha256": target_actual_sha,
                    }
                    continue

                if not env_compat:
                    venv_cache[(side, ver, env_id)] = {
                        "ready": False,
                        "reason": "environment_incompatible",
                        "detail": f"host {runtime_version}/{info['platform']} incompatible with {env_cfg[requires_key]}/{env_cfg['platform']}",
                        "artifact_sha256": target_actual_sha,
                    }
                    continue

                cache_key_payload = canonical_json(
                    {
                        "runtime": info,
                        "wheels": sorted(items),
                        "base_req_sha": base_req_sha_for_cache,
                    }
                )
                cache_key = hashlib.sha256(cache_key_payload.encode("utf-8")).hexdigest()[:32]
                venv_specs.append(
                    (
                        side,
                        ver,
                        env_id,
                        {
                            "venv_dir": scratch / f"venv_{side}_{env_id}",
                            "pinned_wheels": [(p, v, sha) for _, p, v, _, sha, _ in items],
                            "artifacts": [item[1:] for item in items],
                            "base_req_lines": list(base_req_lines),
                            "artifact_sha256": target_actual_sha,
                            "cache_key": cache_key,
                        },
                    )
                )

        # A failed ABI preflight cannot produce evidence for either side in that environment.
        abi_failed_envs = {eid for (_, _, eid), state in venv_cache.items()
                           if state["reason"] == "artifact_abi_incompatible"}
        runnable = []
        for side, ver, eid, spec in venv_specs:
            if eid in abi_failed_envs:
                venv_cache[side, ver, eid] = {"ready": False, "reason": "artifact_abi_incompatible",
                                            "detail": "skipped due to peer wheel ABI incompatibility",
                                            "artifact_sha256": spec["artifact_sha256"]}
            else:
                runnable.append((side, ver, eid, spec))
        venv_specs = runnable

        # Prepare base & candidate isolated environments in parallel (up to 4 workers).
        if venv_specs:
            def _build_one(spec: tuple[str, str, str, dict[str, Any]]) -> tuple[tuple[str, str, str], dict[str, Any], bool]:
                side, ver, env_id, info = spec
                timeout = max(90, args.timeout or 90)
                if node:
                    ok_env, vpy, err_detail, hit = _core_attr('prepare_isolated_node_env', prepare_isolated_node_env)(
                        env_dir=info["venv_dir"], artifacts=info["artifacts"], find_links=find_links,
                        runtime_info=info_runtime, cache_dir=cache_dir,
                    )
                    hit = ok_env and cache_dir is not None and vpy.is_relative_to(cache_dir)
                elif cargo:
                    ok_env, vpy, err_detail, hit = _core_attr('prepare_isolated_cargo_env', prepare_isolated_cargo_env)(
                        env_dir=info["venv_dir"], artifacts=info["artifacts"], find_links=find_links,
                        runtime_info=info_runtime, cache_dir=cache_dir,
                    )
                    hit = ok_env and cache_dir is not None and vpy.is_relative_to(cache_dir)
                elif cli_eco:
                    ok_env, vpy, err_detail, hit = _core_attr('prepare_isolated_cli_env', prepare_isolated_cli_env)(
                        env_dir=info["venv_dir"], artifacts=info["artifacts"], find_links=find_links,
                        runtime_info=info_runtime, cache_dir=cache_dir,
                    )
                    hit = ok_env and cache_dir is not None and vpy.is_relative_to(cache_dir)
                else:
                    ok_env, vpy, err_detail, hit = _core_attr('prepare_isolated_venv', prepare_isolated_venv)(
                        venv_dir=info["venv_dir"], scratch_root=scratch, pinned_wheels=info["pinned_wheels"],
                        find_links=find_links, base_req_lines=info["base_req_lines"], timeout_seconds=timeout,
                        cache_dir=cache_dir, cache_key=info["cache_key"],
                        python_exe=info_runtime["executable"],
                    )
                if not ok_env or vpy is None:
                    return (
                        (side, ver, env_id),
                        {
                            "ready": False,
                            "reason": "env_setup_failed",
                            "detail": err_detail or "isolated environment setup failed",
                            "artifact_sha256": info["artifact_sha256"],
                        },
                        hit,
                    )
                return (
                    (side, ver, env_id),
                    {
                        "ready": True,
                        "vpy": vpy,
                        "artifact_sha256": info["artifact_sha256"],
                    },
                    hit,
                )

            info_runtime = info
            batches = {}
            for spec in venv_specs:
                key = spec[3]["cache_key"] if cache_dir is not None else spec[:3]
                batches.setdefault(key, []).append(spec)
            results = _execution_map(args, 4, _build_one, [specs[0] for specs in batches.values()])
            for specs, (_, state, hit) in zip(batches.values(), results):
                for spec in specs:
                    venv_cache[spec[:3]] = state
                any_cache_used |= hit

        # Evaluate every (property_id, environment_id) in deterministic sorted order
        cell_specs: list[tuple[str, str, dict[str, Any]]] = []
        for prop in lock["properties"]:
            for env_id in prop["environments"]:
                if env_id in selected_envs:
                    cell_specs.append((prop["id"], env_id, prop))
        cell_specs.sort(key=lambda t: (t[0], t[1]))

        if not cell_specs:
            raise KeelpinError("no lock properties match the selected environments")

        matrix: list[dict[str, Any]] = []
        for prop_id, env_id, prop in cell_specs:
            fix_cfg = prop["fixture"]
            fix_rel = fix_cfg["path"]
            fix_expected = fix_cfg["sha256"]
            env_cfg = declared_envs[env_id]
            timeout_s = args.timeout if args.timeout is not None else int(fix_cfg.get("timeout_seconds", 30))

            base_env_state = venv_cache[("base", base_version, env_id)]
            cand_env_state = venv_cache[("candidate", cand_version, env_id)]

            fix_path, fix_actual, fix_error_reason = _delete_pinned_path(
                consumer_stage, fix_rel, fix_expected, "fixture", fixtures_dir=fixtures_dir, stage_overlay=True,
            )

            fixture_meta = {
                "path": fix_rel,
                "expected_sha256": fix_expected,
                "actual_sha256": fix_actual,
                "verified": fix_error_reason is None,
            }

            def _unverified_row(reason: str, detail_b: str | None, detail_c: str | None) -> dict[str, Any]:
                return {
                    "property_id": prop_id,
                    "environment": env_id,
                    "observable": prop["observable"],
                    "comparison_mode": prop["comparison"]["mode"],
                    "status": "non verificato",
                    "change_kind": "none",
                    "reason": reason,
                    "fixture": fixture_meta,
                    "base": {
                        "version": base_version,
                        "artifact_sha256": base_env_state.get("artifact_sha256"),
                        "executed": False,
                        "holds": None,
                        "observed": None,
                        "detail": detail_b,
                    },
                    "candidate": {
                        "version": cand_version,
                        "artifact_sha256": cand_env_state.get("artifact_sha256"),
                        "executed": False,
                        "holds": None,
                        "observed": None,
                        "detail": detail_c,
                    },
                }

            if not attribution_clean:
                matrix.append(
                    _unverified_row(
                        "unattributable_consumer_change",
                        "non-dependency consumer files changed between base and candidate",
                        "non-dependency consumer files changed between base and candidate",
                    )
                )
                continue

            if fix_error_reason is not None:
                fix_error_detail = f"{fix_error_reason}: {fix_rel}"
                matrix.append(_unverified_row(fix_error_reason, fix_error_detail, fix_error_detail))
                continue

            if not base_env_state["ready"] or not cand_env_state["ready"]:
                reason = base_env_state["reason"] if not base_env_state["ready"] else cand_env_state["reason"]
                matrix.append(
                    _unverified_row(
                        reason,
                        base_env_state.get("detail") if not base_env_state["ready"] else "skipped due to peer setup failure",
                        cand_env_state.get("detail") if not cand_env_state["ready"] else "skipped due to peer setup failure",
                    )
                )
                continue

            # Execute fixture on base and candidate in parallel
            assert fix_path is not None
            def _run_side(pair: tuple[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
                side_name, env_state = pair
                runs: list[dict[str, Any]] = []
                for _ in range(args.repeats):
                    r = run_once(
                        vpy=env_state["vpy"],
                        runner_script=runner_script,
                        consumer_root=consumer_stage,
                        fixture_abs=fix_path.resolve(),
                        entrypoint=fix_cfg["entrypoint"],
                        inputs=prop["inputs"],
                        env_vars=env_cfg.get("env_vars", {}),
                        scratch_root=scratch,
                        timeout_seconds=timeout_s,
                        sandbox=sandbox,
                        **({"node_exe": info["executable"]} if node else {}),
                    )
                    runs.append(r)
                    if not r.get("ok"):
                        break
                if len(runs) > 1 and all(r.get("ok") for r in runs):
                    canonical_vals = {canonical_json(r["value"]) for r in runs}
                    if len(canonical_vals) > 1:
                        return side_name, {
                            "ok": False,
                            "error_kind": "observation_unstable",
                            "detail": f"fixture returned differing observations across {args.repeats} repeats",
                        }
                    return side_name, runs[0]
                return side_name, runs[-1]

            side_runs = dict(_execution_map(args, 2, _run_side, [("base", base_env_state), ("candidate", cand_env_state)]))

            status, change_kind, reason, base_fields, cand_fields = classify_cell(
                prop["comparison"], side_runs["base"], side_runs["candidate"]
            )
            matrix.append(
                {
                    "property_id": prop_id,
                    "environment": env_id,
                    "observable": prop["observable"],
                    "comparison_mode": prop["comparison"]["mode"],
                    "status": status,
                    "change_kind": change_kind,
                    "reason": reason,
                    "fixture": fixture_meta,
                    "base": {
                        "version": base_version,
                        "artifact_sha256": base_env_state["artifact_sha256"],
                        **base_fields,
                    },
                    "candidate": {
                        "version": cand_version,
                        "artifact_sha256": cand_env_state["artifact_sha256"],
                        **cand_fields,
                    },
                }
            )

    counts = {"preservato": 0, "modificato": 0, "non verificato": 0}
    for row in matrix:
        counts[row["status"]] += 1

    if counts["modificato"] > 0:
        overall = "modificato"
        exit_code = EXIT_MODIFICATO
    elif counts["non verificato"] > 0:
        overall = "non verificato"
        exit_code = EXIT_NON_VERIFICATO
    else:
        overall = "preservato"
        exit_code = EXIT_PRESERVATO

    if counts["non verificato"] == 0:
        completion_state = "completed"
    elif counts["preservato"] + counts["modificato"] > 0:
        completion_state = "partial"
    else:
        completion_state = "safely_aborted"

    disposition = "generated" if args.out is not None else "ephemeral"

    rt_keys = {
        "node": ("node_version", "npm_version", NODE_ISOLATION_MODE),
        "cargo": ("cargo_version", "rustc_version", CARGO_ISOLATION_MODE),
        "cli": ("runtime_version", "package_manager_version", CLI_ISOLATION_MODE),
    }.get(eco, ("python_version", "pip_version", "venv_isolated_env_socket_guard"))
    unpinned_cli_sha = cli_eco and any(a["filename"] is not None and a["expected_sha256"] is None for a in artifact_records)
    report: dict[str, Any] = {
        "schema": COMPARE_SCHEMA,
        "mode": "compare",
        "completion_state": completion_state,
        "disposition": disposition,
        "owner_decision": None,
        "action_authority": "none",
        "scope": {
            "quantifier": "tested_cases",
            "ecosystem": lock["ecosystem"],
            "package_manager": lock["package_manager"],
            "dependency": dep_name,
            "base_version": base_version,
            "candidate_version": cand_version,
            "environments": selected_envs,
        },
        "consumer": {
            "snapshot_kind": snapshot_kind,
            "base_snapshot": base_snapshot_id,
            "candidate_snapshot": cand_snapshot_id,
            "lock_path": lock_rel,
            "lock_source": lock_source,
            "lock_sha256": lock_sha256,
        },
        "attribution": {
            "clean": attribution_clean,
            "dependency_manifest_changes": dependency_manifest_changes,
            "lockfile_changes": lockfile_changes,
            "non_dependency_changes": non_dependency_changes,
        },
        "execution_manifest": {
            rt_keys[0]: runtime_version,
            "platform": plat_str,
            rt_keys[1]: manager_version,
            "isolation_mode": BWRAP_MODES[0] if sandbox["available"] else rt_keys[2],
            "network_access": BWRAP_MODES[1] if sandbox["available"] else "blocked_in_runner_not_os_sandbox",
            "repeats": args.repeats,
            "cache_used": any_cache_used,
        },
        "artifacts": sorted(
            artifact_records,
            key=lambda a: (a["environment"], a["side"], a["role"], a["package"], a["version"], a.get("install_path", "")),
        ),
        "summary": {
            "overall_status": overall,
            "total_cells": len(matrix),
            "counts": counts,
        },
        "matrix": matrix,
        "limitations": _runtime_limitations(eco, bwrap=sandbox["available"], unpinned_cli_sha=unpinned_cli_sha),
        "verifier": {"checked": False, "ok": False, "errors": []},
    }

    v_errors = verify_compare_report(report, lock, lock_sha256)
    report["verifier"] = {"checked": True, "ok": len(v_errors) == 0, "errors": v_errors}
    if v_errors:
        raise KeelpinError("internal self-verification failed:\n- " + "\n- ".join(v_errors))

    return report, exit_code, lock


def execute_compare(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    report, exit_code, _ = _execute_compare_with_lock(args)
    return report, exit_code
