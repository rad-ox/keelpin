"""Keelpin delete-check/1 engine and native verifier."""

from __future__ import annotations

import argparse
import copy
import os
import platform
import re
import shutil
import subprocess
import sys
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
        _normalize_extra_env,
        _sandbox_probe,
        _snapshot_pin_digest,
        _verified_wheel_abi_error,
        build_scrubbed_env,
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
        CARGO_NETWORK_MODE,
        CLI_ISOLATION_MODE,
        CLI_NETWORK_MODE,
        DELETE_CHECK_SCHEMA,
        DELETE_PATCH_REASONS,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        NODE_ISOLATION_MODE,
        NODE_NETWORK_MODE,
        NON_VERIFICATO_REASONS,
        SHA256_RE,
        VALID_CHANGE_KINDS,
        VALID_STATUSES,
        VERSION_RE,
        KeelpinError,
        _artifact_record,
        _check_exact_keys,
        _lock_environment_artifacts,
        _runtime_limitations,
        canonical_json,
        cargo_satisfies_requires,
        cli_satisfies_requires,
        compute_directory_tree_sha256,
        export_git_commit,
        find_artifact_path,
        is_safe_relative_path,
        load_lock_file,
        node_satisfies_requires,
        parse_and_validate_base_requirements,
        python_satisfies_requires,
        resolve_git_commit,
        sha256_bytes,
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
        _normalize_extra_env,
        _sandbox_probe,
        _snapshot_pin_digest,
        _verified_wheel_abi_error,
        build_scrubbed_env,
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
        CARGO_NETWORK_MODE,
        CLI_ISOLATION_MODE,
        CLI_NETWORK_MODE,
        DELETE_CHECK_SCHEMA,
        DELETE_PATCH_REASONS,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        NODE_ISOLATION_MODE,
        NODE_NETWORK_MODE,
        NON_VERIFICATO_REASONS,
        SHA256_RE,
        VALID_CHANGE_KINDS,
        VALID_STATUSES,
        VERSION_RE,
        KeelpinError,
        _artifact_record,
        _check_exact_keys,
        _lock_environment_artifacts,
        _runtime_limitations,
        canonical_json,
        cargo_satisfies_requires,
        cli_satisfies_requires,
        compute_directory_tree_sha256,
        export_git_commit,
        find_artifact_path,
        is_safe_relative_path,
        load_lock_file,
        node_satisfies_requires,
        parse_and_validate_base_requirements,
        python_satisfies_requires,
        resolve_git_commit,
        sha256_bytes,
        sha256_file,
        validate_lock_data,
    )


def _core_attr(name: str, fallback: Any) -> Any:
    mod = sys.modules.get("scripts.keelpin_core") or sys.modules.get("keelpin_core")
    return getattr(mod, name, fallback) if mod is not None else fallback

def _delete_cell_specs(lock: dict[str, Any], scope: dict[str, Any]) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    workarounds = {w["id"]: w for w in lock["workarounds"]}
    properties = {p["id"]: p for p in lock["properties"]}
    return {
        (wid, version, env, pid): properties[pid]
        for wid in scope["workarounds"]
        for version in scope["supported_versions"]
        for env in scope["environments"]
        for pid in sorted(set(workarounds[wid]["protected_properties"]))
    }


def _delete_artifact_groups(lock: dict[str, Any], scope: dict[str, Any]) -> dict:
    environments = {e["id"]: e for e in lock["environments"]}
    return {
        (version, env): [(role, pkg, ver, env, filename, digest, location)
                         for role, pkg, ver, filename, digest, location
                         in _lock_environment_artifacts(lock, version, environments[env])]
        for version in scope["supported_versions"]
        for env in scope["environments"]
    }


def _delete_scope_exclusions(lock: dict[str, Any], scope: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    excluded_pins = sorted({p["version"] for p in lock["pinned_versions"]} - set(scope["supported_versions"]))
    excluded_envs = sorted({e["id"] for e in lock["environments"]} - set(scope["environments"]))
    excluded_workarounds = sorted({w["id"] for w in lock["workarounds"]} - set(scope["workarounds"]))
    return excluded_pins, excluded_envs, excluded_workarounds


def _delete_limitations(
    lock: dict[str, Any],
    scope: dict[str, Any],
    matrix: list[dict[str, Any]],
    summaries: list[dict[str, Any]],
    *,
    bwrap: bool = False,
) -> list[str]:
    limits = _runtime_limitations(lock["ecosystem"], delete=True, bwrap=bwrap)
    removable_ids = [s["workaround_id"] for s in summaries if s["removable_on_tested_matrix"]]
    excluded_pins, excluded_envs, excluded_workarounds = _delete_scope_exclusions(lock, scope)
    if len(removable_ids) > 1:
        limits.append(
            f"Workarounds were evaluated individually only; joint removal of {', '.join(removable_ids)} "
            "was not executed, so proposed_lock_draft is withheld (null)."
        )
    elif len(scope["workarounds"]) > 1:
        limits.append("Workarounds were evaluated individually only; joint removal was not executed.")
    if excluded_pins:
        limits.append(f"Lock pinned versions excluded from this run: {', '.join(excluded_pins)}.")
    if excluded_envs:
        limits.append(f"Lock environments excluded from this run: {', '.join(excluded_envs)}.")
    if excluded_workarounds:
        limits.append(f"Lock workarounds excluded from this run: {', '.join(excluded_workarounds)}.")
    if len(removable_ids) == 1 and (excluded_pins or excluded_envs):
        limits.append(
            "proposed_lock_draft is withheld (null) because lock pinned versions or environments were excluded from this run."
        )
    no_diff_ids: list[str] = []
    for wid in removable_ids:
        wa_rows = [row for row in matrix if row["workaround_id"] == wid]
        if wa_rows and all(
            row["with_workaround"]["executed"] and row["without_workaround"]["executed"]
            and row["with_workaround"]["holds"] == row["without_workaround"]["holds"]
            and canonical_json(row["with_workaround"]["observed"]) == canonical_json(row["without_workaround"]["observed"])
            for row in wa_rows
        ):
            no_diff_ids.append(wid)
    if no_diff_ids:
        limits.append(
            f"With- and without-workaround observations did not differ on any tested cell for {', '.join(no_diff_ids)}; "
            "superfluous behavior and an inert selector cannot be distinguished from this run alone."
        )
    return limits


def _delete_summaries(lock: dict[str, Any], scope: dict[str, Any], matrix: list[dict[str, Any]]) -> tuple:
    def overall(counts: dict[str, int]) -> str:
        return next((status for status in ("modificato", "non verificato") if counts[status]), "preservato")

    counts = dict.fromkeys(VALID_STATUSES, 0)
    workarounds = {w["id"]: w for w in lock["workarounds"]}
    by_wa = {wid: dict.fromkeys(VALID_STATUSES, 0) for wid in scope["workarounds"]}
    by_version = {(wid, ver): set() for wid in by_wa for ver in scope["supported_versions"]}
    for row in matrix:
        wid, ver, status = (row[k] for k in ("workaround_id", "version", "status"))
        counts[status] += 1
        by_wa[wid][status] += 1
        by_version[wid, ver].add(status)
    excluded_pins, excluded_envs, _ = _delete_scope_exclusions(lock, scope)
    partial_lock_scope = bool(excluded_pins or excluded_envs)
    summaries, drafts = [], []
    removable = [wid for wid, wa_counts in by_wa.items() if overall(wa_counts) == "preservato"]
    removable_set = set(removable)
    emit_draft = len(removable) == 1 and not partial_lock_scope
    for wid, wa_counts in by_wa.items():
        wa = workarounds[wid]
        info = {"workaround_id": wid, "code_ref": wa["code_ref"], "selector_kind": wa["selectors"]["kind"]}
        status = overall(wa_counts)
        eligible = wid in removable_set
        versions = scope["supported_versions"]
        summaries.append({
            **info, "status": status, "removable_on_tested_matrix": eligible,
            "verified_versions": [v for v in versions if by_version[wid, v] == {"preservato"}],
            "failing_versions": [v for v in versions if "modificato" in by_version[wid, v]],
            "unverified_versions": [v for v in versions if "non verificato" in by_version[wid, v]],
        })
        if eligible and emit_draft:
            steps = [
                "Review the declared code reference and confirm support coverage and selector isolation.",
                "Review the proposed lock draft and rerun the consumer suite before an owner decides on removal.",
            ]
        elif eligible and len(removable) > 1:
            steps = [
                "Review the declared code reference and confirm support coverage and selector isolation.",
                "Joint removal of multiple individually preserved workarounds was not tested; evaluate a single combined workaround before removing more than one together.",
            ]
        elif eligible:
            steps = [
                "Review the declared code reference and confirm support coverage and selector isolation.",
                "Lock pinned versions or environments were excluded from this run; rerun across the full declared lock matrix before editing behavior.lock.json.",
            ]
        else:
            steps = ["Review modified and unverified cells before reconsidering removal."]
        drafts.append({
            **info, "eligible_for_owner_review": eligible, "owner_decision": None,
            "summary": ("All tested cells preserved the protected properties without this workaround individually."
                        if eligible else "At least one tested cell changed or is unverified; keep the workaround."),
            "suggested_steps": steps,
        })
    proposed = None
    if emit_draft:
        proposed = copy.deepcopy(lock)
        proposed["workarounds"] = [w for w in proposed["workarounds"] if w["id"] not in removable_set]
    status = overall(counts)
    summary = {"overall_status": status, "removable_on_tested_matrix": len(removable) == len(by_wa),
               "total_cells": len(matrix), "counts": counts}
    completion = ("completed" if not counts["non verificato"] else
                  "partial" if counts["non verificato"] < len(matrix) else "safely_aborted")
    return summary, summaries, drafts, proposed, completion

def _delete_prepare_venvs(
    args: argparse.Namespace, lock: dict[str, Any], scope: dict[str, Any],
    consumer_stage: Path, scratch: Path, find_links: list[Path], cache_dir: Path | None,
    manifest: dict[str, Any], info: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict]:
    groups = _delete_artifact_groups(lock, scope)
    eco = lock["ecosystem"]
    node = eco == "node"
    cargo = eco == "cargo"
    cli_eco = eco == "cli"
    environments = {e["id"]: e for e in lock["environments"]}
    artifacts = {}
    for items in groups.values():
        for key in items:
            if key in artifacts:
                continue
            artifacts[key] = _artifact_record(*key, find_links, optional_sha256=cli_eco)

    abi_errors = {}
    if eco == "python":
        for key, items in groups.items():
            if detail := _verified_wheel_abi_error((artifacts[item] for item in items), info):
                abi_errors[key] = detail

    def prepare(key: tuple[str, str]) -> dict[str, Any]:
        version, env = key
        items = groups[key]
        target = artifacts[items[0]]
        state = {"artifact_sha256": target["actual_sha256"], "vpy": None}
        if target["filename"] is None:
            return {**state, "reason": "version_not_pinned"}
        if key in abi_errors:
            return {**state, "reason": "artifact_abi_incompatible", "detail": abi_errors[key]}
        for item in items:
            artifact = artifacts[item]
            if not artifact["verified"]:
                reason = "artifact_missing" if artifact["actual_sha256"] is None else "artifact_digest_mismatch"
                return {**state, "reason": reason}
        cfg = environments[env]
        if node:
            req_ok = node_satisfies_requires(manifest["runtime_version"], cfg["node_requires"])
        elif cargo:
            req_ok = cargo_satisfies_requires(manifest["runtime_version"] if info.get("available") else None, cfg["cargo_requires"])
        elif cli_eco:
            req_ok = cli_satisfies_requires(info["version_tuple"], cfg["cli_requires"])
        else:
            req_ok = python_satisfies_requires(info["version_tuple"], cfg["python_requires"])
        if cfg["platform"] not in ("any", info["platform"]) or not req_ok:
            return {**state, "reason": "environment_incompatible"}
        base_lines = []
        base_sha = None
        if "base_requirements" in cfg:
            req = cfg["base_requirements"]
            path, base_sha, error = _delete_pinned_path(consumer_stage, req["path"], req["sha256"], "base_requirements")
            if error:
                return {**state, "reason": "base_requirements_missing" if base_sha is None else error}
            assert path is not None
            ok, base_lines, _ = parse_and_validate_base_requirements(path, lock["dependency"]["name"])
            if not ok:
                return {**state, "reason": "env_setup_failed"}
        payload = (closure_specs[key] if key in closure_specs else [version, env, info, sorted(items), base_sha])
        cache_key = sha256_bytes(canonical_json(payload).encode()).split(":")[1][:32]
        try:
            if node:
                ok, vpy, _, _ = _core_attr('prepare_isolated_node_env', prepare_isolated_node_env)(
                    env_dir=scratch / f"node_{cache_key}",
                    artifacts=[(pkg, ver, filename, digest, location)
                               for _, pkg, ver, _, filename, digest, location in items],
                    find_links=find_links, cache_dir=cache_dir, runtime_info=info,
                )
            elif cargo:
                ok, vpy, _, _ = _core_attr('prepare_isolated_cargo_env', prepare_isolated_cargo_env)(
                    env_dir=scratch / f"cargo_{cache_key}",
                    artifacts=[(pkg, ver, filename, digest, location)
                               for _, pkg, ver, _, filename, digest, location in items],
                    find_links=find_links, cache_dir=cache_dir, runtime_info=info,
                )
            elif cli_eco:
                ok, vpy, _, _ = _core_attr('prepare_isolated_cli_env', prepare_isolated_cli_env)(
                    env_dir=scratch / f"cli_{cache_key}",
                    artifacts=[(pkg, ver, filename, digest, location)
                               for _, pkg, ver, _, filename, digest, location in items],
                    find_links=find_links, cache_dir=cache_dir, runtime_info=info,
                )
            else:
                ok, vpy, _, _ = _core_attr('prepare_isolated_venv', prepare_isolated_venv)(
                    venv_dir=scratch / f"venv_{cache_key}", scratch_root=scratch,
                    pinned_wheels=[(pkg, ver, digest) for _, pkg, ver, _, _, digest, _ in items],
                    find_links=find_links, base_req_lines=base_lines, timeout_seconds=max(90, args.timeout or 90),
                    cache_dir=cache_dir, cache_key=cache_key,
                    python_exe=info["executable"],
                )
        except OSError:
            ok, vpy = False, None
        if not ok or vpy is None:
            return {**state, "reason": "env_setup_failed"}
        return {**state, "vpy": vpy, "reason": None}

    closure_specs = {}
    if getattr(args, "schema_version", "1") == "2":
        for key, items in groups.items():
            spec = environments[key[1]]
            closure_specs[key] = [
                "keelpin.dependency-closure/1", lock["ecosystem"], info,
                [[role, pkg, ver, filename, digest, where] for role, pkg, ver, _, filename, digest, where in items],
                {field: value for field, value in spec.items() if field not in ("id", "env_vars", "base_artifacts")},
            ]
    cohorts = {}
    for key in groups:
        identity = canonical_json(closure_specs[key]) if key in closure_specs else key
        cohorts.setdefault(identity, []).append(key)
    representatives = [keys[0] for keys in cohorts.values()]
    prepared = _execution_map(args, 4, prepare, representatives)
    states = {key: state for keys, state in zip(cohorts.values(), prepared) for key in keys}
    # Record cache participation, not transient first-run versus replay hit status.
    manifest["cache_used"] = cache_dir is not None and any(s["vpy"] is not None for s in states.values())
    return list(artifacts.values()), states


def _delete_patch_stage(
    stage: Path, without_stage: Path, selectors: dict[str, Any], fixtures_dir: Path | None,
) -> str | None:
    path, _, reason = _delete_pinned_path(stage, selectors["without_patch_path"],
                                          selectors["without_patch_sha256"], "workaround_patch",
                                          fixtures_dir=fixtures_dir, stage_overlay=True)
    if reason:
        return reason
    assert path is not None
    try:
        shutil.copytree(stage, without_stage, symlinks=True)
        env = build_scrubbed_env(without_stage.parent)
        env.update(GIT_CEILING_DIRECTORIES=str(without_stage.parent), GIT_CONFIG_NOSYSTEM="1")
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", "apply", "--", str(path)],
            cwd=without_stage, env=env, capture_output=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "workaround_patch_failed"
    return None if result.returncode == 0 else "workaround_patch_failed"


def _delete_run_fixture(repeats: int, *, node: bool = False, ecosystem: str | None = None, **kwargs: Any) -> dict[str, Any]:
    eco = ecosystem or ("node" if node else "python")
    if eco == "node":
        runner_fn = _core_attr("run_node_fixture_once", run_node_fixture_once)
    elif eco == "cargo":
        runner_fn = _core_attr("run_cargo_fixture_once", run_cargo_fixture_once)
    elif eco == "cli":
        runner_fn = _core_attr("run_cli_fixture_once", run_cli_fixture_once)
    else:
        runner_fn = _core_attr("run_fixture_once", run_fixture_once)
    first = None
    for _ in range(repeats):
        try:
            result = runner_fn(**kwargs)
        except (OSError, ValueError):
            return {"ok": False, "error_kind": "fixture_execution_error", "detail": "fixture could not be executed"}
        if first is not None and canonical_json(first) != canonical_json(result):
            return {"ok": False, "error_kind": "observation_unstable",
                    "detail": f"fixture returned differing results across {repeats} repeats"}
        first = result
    assert first is not None
    return first


def _delete_matrix(
    args: argparse.Namespace, lock: dict[str, Any], scope: dict[str, Any],
    stage: Path, scratch: Path, states: dict, cache_dir: Path | None,
    fixtures_dir: Path | None, sandbox: dict[str, Any], info: dict[str, Any],
) -> list[dict[str, Any]]:
    node = lock["ecosystem"] == "node"
    runner = scratch / ("runner.mjs" if node else "runner.py")
    runner.write_text(runtime.NODE_RUNNER_CODE if node else runtime.PYTHON_RUNNER_CODE, encoding="utf-8")
    workarounds = {w["id"]: w for w in lock["workarounds"]}
    environments = {e["id"]: e for e in lock["environments"]}
    variants = {}
    for prop in lock["properties"]:
        fixture = prop["fixture"]
        _delete_pinned_path(stage, fixture["path"], fixture["sha256"], "fixture",
                            fixtures_dir=fixtures_dir, stage_overlay=True)
    for wid in scope["workarounds"]:
        selectors = workarounds[wid]["selectors"]
        if selectors["kind"] == "patch":
            without_stage = scratch / f"without_{wid}"
            reason = _delete_patch_stage(stage, without_stage, selectors, fixtures_dir)
            if reason is None:
                for prop in lock["properties"]:
                    fixture = prop["fixture"]
                    rel, digest = fixture["path"], fixture["sha256"]
                    _, _, original_error = _delete_pinned_path(stage, rel, digest, "fixture")
                    _, _, patched_error = _delete_pinned_path(without_stage, rel, digest, "fixture")
                    if original_error is None and patched_error is not None:
                        reason = "workaround_not_isolable"
                        break
            variants[wid] = without_stage, reason

    def scrub(value: Any) -> Any:
        if isinstance(value, str):
            cleaned = value.replace(str(scratch), "<scratch>")
            return cleaned.replace(str(cache_dir), "<cache>") if cache_dir else cleaned
        if isinstance(value, list):
            return [scrub(v) for v in value]
        if isinstance(value, dict):
            return {scrub(k): scrub(v) for k, v in value.items()}
        return value

    matrix = []
    for (wid, version, env, pid), prop in _delete_cell_specs(lock, scope).items():
        selectors = workarounds[wid]["selectors"]
        kind = selectors["kind"]
        env_vars = environments[env].get("env_vars", {})
        fix = prop["fixture"]
        _, actual, fixture_error = _delete_pinned_path(stage, fix["path"], fix["sha256"], "fixture",
                                                       fixtures_dir=fixtures_dir)
        without_stage, variant_error = variants.get(wid, (stage, None))
        state = states[version, env]
        reason = (state["reason"] or fixture_error or variant_error
                  or ("environment_incompatible" if env not in prop["environments"] else None))
        if reason is None and kind == "entrypoints" and selectors["with_entrypoint"] == selectors["without_entrypoint"]:
            reason = "workaround_not_isolable"
        if reason is None and kind == "env_vars":
            effective = [_normalize_extra_env(env_vars | selectors[side], node=node)
                         for side in ("with_workaround", "without_workaround")]
            if effective[0] == effective[1]:
                reason = "workaround_not_isolable"

        if reason:
            status, change = "non verificato", "none"
            with_fields = without_fields = {"executed": False, "holds": None, "observed": None,
                                            "detail": state.get("detail", reason)}
        else:
            results = []
            for side, root, entry in (("with_workaround", stage, "with_entrypoint"),
                                      ("without_workaround", without_stage, "without_entrypoint")):
                raw = _delete_run_fixture(
                    args.repeats, node=node, ecosystem=lock["ecosystem"], vpy=state["vpy"], runner_script=runner,
                    consumer_root=root, fixture_abs=root / fix["path"],
                    entrypoint=selectors[entry] if kind == "entrypoints" else fix["entrypoint"],
                    inputs=prop["inputs"], env_vars=env_vars | selectors[side] if kind == "env_vars" else env_vars,
                    scratch_root=scratch, timeout_seconds=args.timeout or fix.get("timeout_seconds", 30),
                    sandbox=sandbox, **({"node_exe": info["executable"]} if node else {}),
                )
                if raw.get("ok") and canonical_json(raw["value"]) != canonical_json(scrub(raw["value"])):
                    raw = {"ok": False, "error_kind": "fixture_execution_error",
                           "detail": "fixture result contains an ephemeral path"}
                results.append(scrub(raw))
            status, change, reason, with_fields, without_fields = classify_cell(prop["comparison"], *results)
        side_meta = {"version": version, "artifact_sha256": state["artifact_sha256"]}
        matrix.append({
            "workaround_id": wid, "version": version, "environment": env, "property_id": pid,
            "observable": prop["observable"], "comparison_mode": prop["comparison"]["mode"], "selector_kind": kind,
            "status": status, "change_kind": change, "reason": reason,
            "fixture": {"path": fix["path"], "expected_sha256": fix["sha256"], "actual_sha256": actual,
                        "verified": fixture_error is None},
            "with_workaround": {**side_meta, **with_fields}, "without_workaround": {**side_meta, **without_fields},
        })
    return matrix


def _execute_delete_check_with_lock(args: argparse.Namespace) -> tuple[dict[str, Any], int, dict[str, Any]]:
    repo = args.repo.resolve()
    if not repo.is_dir():
        raise KeelpinError(f"consumer repository directory not found: {repo}")
    fixtures_dir = _fixtures_directory(args)
    sandbox = _sandbox_probe(args.sandbox)
    lock_path = Path(os.path.abspath(repo / args.lock))
    cache_dir = args.cache_dir.resolve() if args.cache_dir else None
    if args.out is not None:
        _assert_outside_repo(args.out, repo, "--out")
        if args.out.resolve() == lock_path.resolve() or (args.out.is_file() and args.out.stat().st_nlink > 1):
            raise KeelpinError("refusing to write output over the lockfile or a hard-linked file")
    if cache_dir is not None:
        _assert_outside_repo(cache_dir, repo, "--cache-dir")
        if cache_dir.exists() and not cache_dir.is_dir():
            raise KeelpinError("--cache-dir must be a directory")
    find_links = [p.resolve() for p in args.find_links]
    if any(not p.is_dir() for p in find_links):
        raise KeelpinError("--find-links must point to a directory")
    if args.repeats < 1 or (args.timeout is not None and args.timeout < 1):
        raise KeelpinError("--repeats and --timeout must be >= 1")
    versions = args.supported_version
    if any(not VERSION_RE.fullmatch(v) for v in versions):
        raise KeelpinError("--supported-version must specify an exact version")

    local_lock = lock_path.is_relative_to(repo)
    lock_rel = lock_path.relative_to(repo).as_posix() if local_lock else lock_path.name
    if not local_lock:
        lock, lock_sha = load_lock_file(lock_path)
    scratch_parent = Path(tempfile.gettempdir()).resolve()
    _assert_outside_repo(scratch_parent, repo, "scratch directory")
    with tempfile.TemporaryDirectory(prefix="keelpin_delete_", dir=scratch_parent) as directory:
        scratch = Path(directory).resolve()
        stage = scratch / "consumer_snapshot"
        if args.snapshot_ref:
            snapshot = resolve_git_commit(repo, args.snapshot_ref)
            export_git_commit(repo, snapshot, stage)
            kind, lock_source = "git_commit", "base_commit" if local_lock else "external_file"
        else:
            shutil.copytree(repo, stage, symlinks=True, ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", "*.pyc", "*.pyo"
            ))
            kind, lock_source = "directory_tree", "working_tree" if local_lock else "external_file"
        if local_lock:
            staged_lock = (stage / lock_rel).resolve()
            if not staged_lock.is_relative_to(stage):
                raise KeelpinError("snapshot lockfile path escapes the staged consumer")
            lock, lock_sha = load_lock_file(staged_lock)
        eco = lock["ecosystem"]
        node = eco == "node"
        if kind == "directory_tree":
            snapshot = compute_directory_tree_sha256(stage, node=node)
        if not lock["workarounds"]:
            raise KeelpinError("delete-check requires at least one declared workaround")
        scope = {"quantifier": "tested_cases", "ecosystem": eco,
                 "package_manager": lock["package_manager"], "dependency": lock["dependency"]["name"],
                 "supported_versions": sorted(set(versions or [p["version"] for p in lock["pinned_versions"]]))}
        for field, requested in (("workarounds", args.workaround), ("environments", args.environment)):
            declared = {item["id"] for item in lock[field]}
            unknown = set(requested) - declared
            if unknown:
                raise KeelpinError(f"unknown {field}: {', '.join(sorted(unknown))}")
            scope[field] = sorted(set(requested) or declared)
        info = _inspect_runtime(args, eco)
        if node:
            runtime_version, manager_version = info["node_version"], info["npm_version"] or "unavailable"
            iso_pair = (NODE_ISOLATION_MODE, NODE_NETWORK_MODE)
        elif eco == "cargo":
            runtime_version, manager_version = info["cargo_version"], info["rustc_version"] or "unavailable"
            iso_pair = (CARGO_ISOLATION_MODE, CARGO_NETWORK_MODE)
        elif eco == "cli":
            runtime_version, manager_version = info["cli_runtime_version"], "cli"
            iso_pair = (CLI_ISOLATION_MODE, CLI_NETWORK_MODE)
        else:
            runtime_version, manager_version = info["version_str"], info["pip_version"] or "unavailable"
            iso_pair = ("disposable_venv", "blocked_python_level")
        manifest = {
            "runtime_version": runtime_version, "platform": f"{info['platform']}-{info.get('machine', platform.machine())}",
            "package_manager_version": manager_version,
            "isolation_mode": BWRAP_MODES[0] if sandbox["available"] else iso_pair[0],
            "network_access": BWRAP_MODES[1] if sandbox["available"] else iso_pair[1],
            "repeats": args.repeats, "cache_used": False,
        }
        artifacts, states = _delete_prepare_venvs(args, lock, scope, stage, scratch, find_links, cache_dir, manifest, info)
        matrix = _delete_matrix(args, lock, scope, stage, scratch, states, cache_dir, fixtures_dir, sandbox, info)
    summary, summaries, drafts, proposed, completion = _delete_summaries(lock, scope, matrix)
    unpinned_cli = eco == "cli" and any(a["filename"] is not None and a["expected_sha256"] is None for a in artifacts)
    limits = _delete_limitations(lock, scope, matrix, summaries, bwrap=sandbox["available"])
    if unpinned_cli:
        limits = [*limits, *_runtime_limitations("cli", delete=True, bwrap=sandbox["available"], unpinned_cli_sha=True)[-1:]]
    report = {
        "schema": DELETE_CHECK_SCHEMA, "mode": "delete-check", "completion_state": completion,
        "disposition": "generated" if args.out else "ephemeral", "owner_decision": None, "action_authority": "none",
        "scope": scope,
        "consumer": {"snapshot_kind": kind, "snapshot": snapshot, "lock_path": lock_rel,
                     "lock_source": lock_source, "lock_sha256": lock_sha},
        "execution_manifest": manifest, "artifacts": artifacts, "summary": summary,
        "workarounds_summary": summaries, "matrix": matrix, "removal_drafts": drafts,
        "proposed_lock_draft": proposed,
        "limitations": limits,
        "verifier": {"checked": True, "ok": True, "errors": []},
    }
    errors = verify_delete_check_report(report, lock, lock_sha)
    if errors:
        raise KeelpinError("delete-check self-verification failed: " + "; ".join(errors))
    return report, {"preservato": EXIT_PRESERVATO, "modificato": EXIT_MODIFICATO,
                    "non verificato": EXIT_NON_VERIFICATO}[summary["overall_status"]], lock


def execute_delete_check(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    report, exit_code, _ = _dispatch_delete_check(args)
    return report, exit_code


def _dispatch_delete_check(args: argparse.Namespace) -> tuple[dict[str, Any], int, dict[str, Any]]:
    version = getattr(args, "schema_version", "1")
    if version == "2":
        return _import_sibling("keelpin_removal").execute(args)
    if version != "1" or getattr(args, "jobs", None) is not None or any(getattr(args, field, None) for field in (
        "removal_plan", "remove_set", "without_ref", "control_version", "require_activation", "fail_fast",
    )):
        raise KeelpinError("removal sets, plans, Git variants and activation require --schema-version 2")
    return _execute_delete_check_with_lock(args)


def verify_delete_check_report(
    report: Any, lock: dict[str, Any], lock_sha256: str, *,
    repo_root: Path | None = None, find_links: list[Path] | None = None,
    fixtures_dir: Path | None = None,
) -> list[str]:
    """Check report shape, declared coverage, evidence bindings and non-promotion."""
    errors: list[str] = []

    def keys(value: Any, expected: str, label: str) -> bool:
        return _check_exact_keys(value, set(expected.split()), label, errors)

    def text(value: Any) -> bool:
        return isinstance(value, str) and bool(value)

    def digest(value: Any) -> bool:
        return isinstance(value, str) and SHA256_RE.fullmatch(value) is not None

    def binding(label: str, actual: Any, expected: Any) -> None:
        if canonical_json(actual) != canonical_json(expected):
            errors.append(f"{label} does not match computed evidence")

    if not keys(report,
                "schema mode completion_state disposition owner_decision action_authority scope consumer "
                "execution_manifest artifacts summary workarounds_summary matrix removal_drafts proposed_lock_draft "
                "limitations verifier", "report"):
        return errors
    for field, expected in (("schema", DELETE_CHECK_SCHEMA), ("mode", "delete-check"), ("owner_decision", None),
                            ("action_authority", "none"), ("verifier", {"checked": True, "ok": True, "errors": []})):
        binding(field, report[field], expected)
    if report["disposition"] not in ("ephemeral", "generated"):
        errors.append("disposition is invalid")
    limitations = report["limitations"]
    bwrap = (isinstance(report["execution_manifest"], dict)
             and report["execution_manifest"].get("isolation_mode") == BWRAP_MODES[0])
    if (not isinstance(limitations, list) or not all(text(v) for v in limitations)
            or not set(_runtime_limitations(lock["ecosystem"], delete=True, bwrap=bwrap)) <= set(limitations)):
        errors.append("limitations must state the tested scope, isolation boundary and lack of deletion authority")

    scope = report["scope"]
    if not keys(scope, "quantifier ecosystem package_manager dependency supported_versions environments workarounds", "scope"):
        return errors
    for field, expected in (("quantifier", "tested_cases"), ("ecosystem", lock["ecosystem"]),
                            ("package_manager", lock["package_manager"]), ("dependency", lock["dependency"]["name"])):
        binding(f"scope.{field}", scope[field], expected)
    workarounds = {w["id"]: w for w in lock["workarounds"]}
    environments = {e["id"]: e for e in lock["environments"]}
    for field, valid_ids in (("supported_versions", None), ("environments", environments), ("workarounds", workarounds)):
        values = scope[field]
        if (not isinstance(values, list) or not values or not all(text(v) for v in values)
                or values != sorted(set(values))
                or not all(v in valid_ids if valid_ids is not None else VERSION_RE.fullmatch(v) for v in values)):
            errors.append(f"scope.{field} must be nonempty, canonical, and valid for the lock")
            return errors

    consumer = report["consumer"]
    if not keys(consumer, "snapshot_kind snapshot lock_path lock_source lock_sha256", "consumer"):
        return errors
    binding("consumer.lock_sha256", consumer["lock_sha256"], lock_sha256)
    kind, snapshot = consumer["snapshot_kind"], consumer["snapshot"]
    if kind == "git_commit":
        if (not text(snapshot) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", snapshot)
                or consumer["lock_source"] not in ("candidate_commit", "base_commit", "external_file")):
            errors.append("consumer Git snapshot or lock source is invalid")
            return errors
        if repo_root is not None:
            try:
                binding("consumer.snapshot", snapshot, resolve_git_commit(repo_root, snapshot))
            except (KeelpinError, OSError, subprocess.SubprocessError):
                errors.append("consumer Git snapshot could not be resolved")
                return errors
    elif kind == "directory_tree":
        if not digest(snapshot) or consumer["lock_source"] not in ("working_tree", "external_file"):
            errors.append("consumer directory snapshot or lock source is invalid")
        elif repo_root is not None and not repo_root.is_dir():
            errors.append("consumer directory snapshot could not be resolved")
            return errors
        elif repo_root is not None:
            binding("consumer.snapshot", snapshot, compute_directory_tree_sha256(repo_root, node=lock["ecosystem"] == "node"))
    else:
        errors.append("consumer.snapshot_kind is invalid")
    if not is_safe_relative_path(consumer["lock_path"]):
        errors.append("consumer.lock_path must be safe and relative")

    manifest = report["execution_manifest"]
    manifest_text = "runtime_version platform package_manager_version isolation_mode network_access"
    if keys(manifest, f"{manifest_text} repeats cache_used", "execution_manifest"):
        if not all(text(manifest[k]) for k in manifest_text.split()):
            errors.append("execution_manifest descriptions must be nonempty strings")
        if type(manifest["repeats"]) is not int or manifest["repeats"] < 1 or type(manifest["cache_used"]) is not bool:
            errors.append("execution_manifest repeats or cache_used is invalid")
        modes = (manifest["isolation_mode"], manifest["network_access"])
        if any(value in BWRAP_MODES for value in modes) and modes != BWRAP_MODES:
            errors.append("execution_manifest has inconsistent bwrap isolation and network modes")
        if lock["ecosystem"] == "node" and modes not in (BWRAP_MODES, (NODE_ISOLATION_MODE, NODE_NETWORK_MODE)):
            errors.append("execution_manifest isolation and network modes do not match the node/npm adapter")
        if lock["ecosystem"] == "cargo" and modes not in (BWRAP_MODES, (CARGO_ISOLATION_MODE, CARGO_NETWORK_MODE)):
            errors.append("execution_manifest isolation and network modes do not match the cargo adapter")
        if lock["ecosystem"] == "cli" and modes not in (BWRAP_MODES, (CLI_ISOLATION_MODE, CLI_NETWORK_MODE)):
            errors.append("execution_manifest isolation and network modes do not match the cli adapter")

    groups = _delete_artifact_groups(lock, scope)
    expected_artifacts = dict.fromkeys(key for group in groups.values() for key in group)
    artifact_fields = "role package version environment filename expected_sha256"
    artifacts = report["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(expected_artifacts):
        errors.append("artifacts do not cover the declared pins")
        return errors
    records = {}
    cli_eco = lock["ecosystem"] == "cli"
    for index, (record, key) in enumerate(zip(artifacts, expected_artifacts)):
        label = f"artifacts[{index}]"
        *fields, location = key
        path_field = " install_path" if location else ""
        if not keys(record, f"{artifact_fields} actual_sha256 verified{path_field}", label):
            return errors
        binding(label, [record[k] for k in artifact_fields.split()], fields)
        if location:
            binding(f"{label}.install_path", record["install_path"], location)
        filename, expected = fields[-2:]
        actual = record["actual_sha256"]
        optional_sha = cli_eco and filename is not None and expected is None
        if actual is not None and (not digest(actual) or (expected is None and not optional_sha)):
            errors.append(f"{label}.actual_sha256 invalid")
        expected_verified = (actual is not None and digest(actual)) if optional_sha else (expected is not None and expected == actual)
        binding(f"{label}.verified", record["verified"], expected_verified)
        if find_links is not None and record["verified"] is True and filename is not None:
            path = find_artifact_path(find_links, filename)
            ref_sha = actual if optional_sha else expected
            try:
                binding(f"{label} on-disk digest", sha256_file(path) if path else None, ref_sha)
            except OSError:
                errors.append(f"{label} on-disk artifact could not be read")
        records[key] = record

    def check_pin(relative: str, expected: str, label: str, *, overlay: bool = True) -> None:
        if repo_root is None and (not overlay or fixtures_dir is None):
            return
        actual = _snapshot_pin_digest(repo_root, snapshot if kind == "git_commit" else None,
                                      relative, fixtures_dir if overlay else None)
        binding(f"{label} snapshot digest", actual, expected)

    if consumer["lock_source"] != "external_file" and is_safe_relative_path(consumer["lock_path"]):
        check_pin(consumer["lock_path"], lock_sha256, "consumer.lock_path", overlay=False)
    specs = _delete_cell_specs(lock, scope)
    matrix = report["matrix"]
    if not isinstance(matrix, list) or len(matrix) != len(specs):
        errors.append("matrix does not cover the declared workaround × version × environment × property scope")
        return errors
    matrix_fields = "workaround_id version environment property_id"
    side_fields = "version artifact_sha256 executed holds observed detail"
    for index, (row, (cell, prop)) in enumerate(zip(matrix, specs.items())):
        label = f"matrix[{index}]"
        if not keys(row, f"{matrix_fields} observable comparison_mode selector_kind status change_kind reason fixture "
                         "with_workaround without_workaround", label):
            return errors
        binding(f"{label} coordinates", [row[k] for k in matrix_fields.split()], list(cell))
        wid, version, env, _ = cell
        selectors = workarounds[wid]["selectors"]
        comparison = prop["comparison"]
        binding(f"{label}.selector_kind", row["selector_kind"], selectors["kind"])
        binding(f"{label}.observable", row["observable"], prop["observable"])
        binding(f"{label}.comparison_mode", row["comparison_mode"], comparison["mode"])
        status, change, reason = row["status"], row["change_kind"], row["reason"]
        if status not in VALID_STATUSES or change not in VALID_CHANGE_KINDS or not text(reason):
            errors.append(f"{label} has invalid status, change_kind or reason")
            return errors
        fixture = row["fixture"]
        if not keys(fixture, "path expected_sha256 actual_sha256 verified", f"{label}.fixture"):
            return errors
        path, expected = prop["fixture"]["path"], prop["fixture"]["sha256"]
        binding(f"{label}.fixture.path", fixture["path"], path)
        binding(f"{label}.fixture.expected_sha256", fixture["expected_sha256"], expected)
        if fixture["actual_sha256"] is not None and not digest(fixture["actual_sha256"]):
            errors.append(f"{label}.fixture.actual_sha256 is invalid")
        binding(f"{label}.fixture.verified", fixture["verified"], fixture["actual_sha256"] == expected)
        if fixture["verified"] is True:
            check_pin(path, expected, f"{label}.fixture")

        group = groups[version, env]
        target = records[group[0]]
        sides = [row["with_workaround"], row["without_workaround"]]
        for side_name, side in zip(("with_workaround", "without_workaround"), sides):
            side_label = f"{label}.{side_name}"
            if not keys(side, side_fields, side_label):
                return errors
            binding(f"{side_label}.version", side["version"], version)
            binding(f"{side_label}.artifact_sha256", side["artifact_sha256"], target["actual_sha256"])
            if (type(side["executed"]) is not bool or (side["holds"] is not None and type(side["holds"]) is not bool)
                    or (side["detail"] is not None and not isinstance(side["detail"], str))):
                errors.append(f"{side_label} contains invalid observation fields")
                return errors
            if side["executed"] is False and (side["holds"] is not None or side["observed"] is not None):
                errors.append(f"{side_label} cannot claim an observation without execution")

        if status == "non verificato":
            valid_reasons = (NON_VERIFICATO_REASONS - {"unattributable_consumer_change"}) | DELETE_PATCH_REASONS
            if change != "none" or reason not in valid_reasons:
                errors.append(f"{label} has an invalid unverified reason or change_kind")
            if target["filename"] is None:
                binding(f"{label}.reason for unavailable pin", reason, "version_not_pinned")
            if reason in DELETE_PATCH_REASONS - {"workaround_not_isolable"} and selectors["kind"] != "patch":
                errors.append(f"{label} patch failure is inconsistent with selector")
            continue

        if fixture["verified"] is not True or any(records[k]["verified"] is not True for k in group):
            errors.append(f"{label}: conclusive status requires a verified fixture and all artifacts verified")
        if env not in prop["environments"] or not all(s["executed"] and type(s["holds"]) is bool for s in sides):
            errors.append(f"{label}: conclusive status requires an applicable environment and both sides executed")
        if selectors["kind"] == "patch":
            check_pin(selectors["without_patch_path"], selectors["without_patch_sha256"], f"{label}.patch")
        elif selectors["kind"] == "entrypoints" and selectors["with_entrypoint"] == selectors["without_entrypoint"]:
            errors.append(f"{label}: entrypoints do not isolate the workaround")
        elif selectors["kind"] == "env_vars":
            env_vars = environments[env].get("env_vars", {})
            overlays = [
                _normalize_extra_env(env_vars | selectors[name], node=lock["ecosystem"] == "node")
                for name in ("with_workaround", "without_workaround")
            ]
            if overlays[0] == overlays[1]:
                errors.append(f"{label}: environment variables do not isolate the workaround")

        raw = []
        for side_index, side in enumerate(sides):
            observed, holds = side["observed"], side["holds"]
            if side_index == 1 and reason == "candidate_raised_exception":
                if not isinstance(observed, dict) or not text(observed.get("exception_type")) or holds is not False:
                    errors.append(f"{label}: invalid exception observation")
                raw.append({"ok": False, "error_kind": "runtime_exception"})
            elif comparison["mode"] == "exact_match":
                binding(f"{label} exact_match holds", holds, canonical_json(observed) == canonical_json(comparison["expected"]))
                raw.append({"ok": True, "value": observed})
            else:
                flag = "satisfied" if comparison["mode"] == "predicate" else "ok"
                raw.append({"ok": True, "value": {flag: holds, "observed": observed}})
        binding(f"{label} classification", [status, change, reason], list(classify_cell(comparison, *raw)[:3]))

    if errors:
        return errors
    summary, summaries, drafts, proposed, completion = _delete_summaries(lock, scope, matrix)
    required_limits = _delete_limitations(lock, scope, matrix, summaries, bwrap=bwrap)
    if not set(required_limits) <= set(limitations):
        errors.append("limitations must include required joint-removal, excluded-scope, and selector-effect disclosures")
    for field, expected in (("summary", summary), ("workarounds_summary", summaries), ("removal_drafts", drafts),
                            ("proposed_lock_draft", proposed), ("completion_state", completion)):
        binding(field, report[field], expected)
    if proposed is not None:
        removed_ids = [w["id"] for w in lock["workarounds"]
                       if w["id"] not in {item["id"] for item in proposed["workarounds"]}]
        expected_removed = [s["workaround_id"] for s in summaries if s["removable_on_tested_matrix"]]
        excluded_pins, excluded_envs, _ = _delete_scope_exclusions(lock, scope)
        if len(removed_ids) != 1 or removed_ids != expected_removed or excluded_pins or excluded_envs:
            errors.append("proposed_lock_draft must remove exactly one individually verified workaround over full lock pins and environments")
        errors.extend(f"proposed_lock_draft: {error}" for error in validate_lock_data(proposed))
    return errors
