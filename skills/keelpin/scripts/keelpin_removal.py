"""Native delete-check/2 execution, structural verification and rendering."""

from __future__ import annotations

import html
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
from contextlib import contextmanager

if __package__:
    from . import keelpin_core as core
    from . import keelpin_removal_plan as algebra
    from .keelpin_jcs import digest, jcs_bytes
    from .keelpin_scheduler import scheduler
    from .keelpin_staging import NodeStage
else:
    import keelpin_core as core
    import keelpin_removal_plan as algebra
    from keelpin_jcs import digest, jcs_bytes
    from keelpin_scheduler import scheduler
    from keelpin_staging import NodeStage


SCHEMA = "keelpin.delete-check/2"
STATUSES = ("preservato", "modificato", "non verificato")
TREE_IGNORED = {".git", "__pycache__", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
PROTECTED_NAMES = {
    ".gitattributes", "pyproject.toml", "setup.cfg", "setup.py", "uv.lock", "poetry.lock", "pdm.lock",
    "Pipfile", "Pipfile.lock", "pylock.toml", "package.json", "package-lock.json", "npm-shrinkwrap.json",
    "pnpm-lock.yaml", "yarn.lock", ".npmrc", ".python-version", ".node-version", "tsconfig.json",
}
ARTIFACT_PROBLEMS = {
    "artifact_missing", "artifact_digest_mismatch", "artifact_abi_incompatible", "environment_incompatible",
    "env_setup_failed", "version_not_pinned", "base_requirements_missing", "base_requirements_path_invalid",
    "base_requirements_digest_mismatch",
}
VARIANT_PROBLEMS = {
    "workaround_patch_missing", "workaround_patch_digest_mismatch", "workaround_patch_path_invalid",
    "workaround_patch_failed", "composition_requires_explicit_recipe", "workaround_not_isolable",
    "variant_protected_input_changed", "variant_unsafe_tree", "oracle_precedence_unconfirmed",
}
SELECTOR_PROBLEMS = {"selector_environment_rejected", "conflicting_env_assignments", "workaround_not_isolable"}
FIXTURE_PROBLEMS = {"fixture_missing", "fixture_digest_mismatch", "fixture_path_invalid"}
RESULT_ERRORS = {
    "timeout", "fixture_load_error", "fixture_execution_error", "non_canonical_output", "network_blocked",
    "runtime_exception",
}
WAVE_SIZE = 4
SKIP = "skipped_fail_fast"


def _commit_hex(snapshot_id: str) -> str | None:
    if re.fullmatch(r"git:sha1:[0-9a-f]{40}|git:sha256:[0-9a-f]{64}", snapshot_id):
        return snapshot_id.rsplit(":", 1)[1]
    return None


def _commit_id(sha: str) -> str:
    return ("git:sha1:" if len(sha) == 40 else "git:sha256:") + sha


def _request(args, lock: dict) -> tuple[dict, bytes | None]:
    if args.removal_plan is not None:
        algebra.require(not (args.remove_set or args.workaround or args.supported_version or args.environment
                             or args.without_ref or args.control_version or args.require_activation),
                        "--removal-plan cannot be combined with CLI scope selectors")
        raw = args.removal_plan.read_bytes()
        return core.load_strict_json(raw.decode("utf-8")), raw
    selected = args.workaround or [w["id"] for w in lock["workarounds"]]
    if args.without_ref:
        algebra.require(not args.workaround and len(args.remove_set) <= 1,
                        "with --without-ref use at most one --remove-set to declare exact membership")
        groups = []
        for value in args.without_ref:
            label, sep, ref = value.partition("=")
            sha = core.resolve_git_commit(args.repo.resolve(), ref if sep else label)
            groups.append({"members": args.remove_set[0].split(",") if args.remove_set else [],
                           "label": label if sep else sha[:12], "origin": "git_ref", "without_snapshot": _commit_id(sha)})
    elif args.remove_set:
        algebra.require(not args.workaround, "--workaround and --remove-set are mutually exclusive")
        groups = [{"members": entry.split(",")} for entry in args.remove_set]
    else:
        groups = [{"members": [wid], "origin": "single"} for wid in selected]
        if len(selected) > 1:
            groups.append({"members": selected, "origin": "joint_all"})
    return {
        "schema": algebra.PLAN_SCHEMA, "removal_sets": groups,
        "activation_requirement": algebra.REQUIREMENT if args.require_activation else "observe",
        "control_versions": args.control_version,
        "property_scope": getattr(args, "_property_scope", "protected_properties"),
        **({"versions": args.supported_version} if args.supported_version else {}),
        **({"environments": args.environment} if args.environment else {}),
    }, None


def bind_plan(report: dict, lock: dict, plan_bytes: bytes | None) -> None:
    source = report["plan"]["source_sha256"]
    algebra.require((plan_bytes is None and source is None) or (
        plan_bytes is not None and source == core.sha256_bytes(plan_bytes)
    ), "missing, extraneous or mismatched external removal plan")
    if plan_bytes is not None:
        canonical, _, _ = algebra.compile_plan(lock, core.load_strict_json(plan_bytes.decode("utf-8")))
        algebra.require(canonical | {"source_sha256": source} == report["plan"], "external removal plan does not match canonical plan")


def tree_manifest(root: Path) -> list:
    entries = []
    seen = set()
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if not algebra.portable_path(relative) or relative.casefold() in seen:
            raise algebra.CompositionError("variant_unsafe_tree")
        seen.add(relative.casefold())
        if stat.S_ISDIR(mode):
            entries.append([relative, "directory", False, None])
        elif stat.S_ISREG(mode) and not mode & (stat.S_ISUID | stat.S_ISGID):
            entries.append([relative, "file", bool(mode & 0o111), core.sha256_file(path)])
        else:
            raise algebra.CompositionError("variant_unsafe_tree")
    return sorted(entries)


def tree_delta(before: list, after: list) -> list:
    first = {row[0]: row[1:] for row in before}
    second = {row[0]: row[1:] for row in after}
    return [[path, first.get(path), second.get(path)] for path in sorted(first.keys() | second.keys())
            if first.get(path) != second.get(path)]


@contextmanager
def snapshot(repo: Path, ref: str | None, node: bool, scratch: Path):
    root = scratch / "consumer"
    if ref:
        sha = core.resolve_git_commit(repo, ref)
        core.export_git_commit(repo, sha, root)
        yield root, "git_commit", _commit_id(sha)
    else:
        ignored = TREE_IGNORED | ({"node_modules"} if node else set())
        shutil.copytree(repo, root, symlinks=True, ignore=shutil.ignore_patterns(*ignored, "*.pyc", "*.pyo"))
        yield root, "directory_tree", None


def _protected(lock: dict, lock_path: str, plan: dict) -> set[str]:
    return {
        lock_path, lock["dependency"]["manifest"],
        *(p["fixture"]["path"] for p in lock["properties"]),
        *(e["base_requirements"]["path"] for e in lock["environments"] if "base_requirements" in e),
        *(w["selectors"]["without_patch_path"] for w in lock["workarounds"] if w["selectors"]["kind"] == "patch"),
        *(p["path"] for group in plan["request"]["removal_sets"] for p in group["composition"].get("patches", [])),
    }


def _protected_path(path: str, protected: set[str]) -> bool:
    name = Path(path).name
    return (any(path == p or p.startswith(path + "/") for p in protected)
            or name in PROTECTED_NAMES or name.startswith(("requirements", "constraints", "pylock."))
            or "node_modules" in Path(path).parts)


def _patch_command(root: Path, patch: Path, *flags: str):
    env = core.build_scrubbed_env(root.parent)
    env.update(GIT_CEILING_DIRECTORIES=str(root.parent), GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(
        ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.autocrlf=false",
         "apply", *flags, "--", str(patch)], cwd=root, env=env, capture_output=True, timeout=30,
    )


def _touched(root: Path, patch: Path) -> set[str]:
    result = _patch_command(root, patch, "--numstat", "-z")
    if result.returncode or not result.stdout.endswith(b"\0"):
        raise algebra.CompositionError("workaround_patch_failed")
    names = set()
    for row in result.stdout[:-1].split(b"\0"):
        parts = row.split(b"\t", 2)
        if len(parts) != 3:
            raise algebra.CompositionError("workaround_patch_path_invalid")
        name = parts[2].decode("utf-8", errors="strict")
        if not algebra.portable_path(name):
            raise algebra.CompositionError("workaround_patch_path_invalid")
        names.add(name)
    return names


def _patch_variant(root: Path, target: Path, recipe: dict, protected: set[str], original: list) -> list:
    patches = []
    touched = set()
    for item in recipe["patches"]:
        path, _, reason = core._delete_pinned_path(root, item["path"], item["sha256"], "workaround_patch")
        if reason:
            raise algebra.CompositionError(reason)
        assert path is not None
        names = _touched(root, path)
        if any(_protected_path(p, protected) for p in names):
            raise algebra.CompositionError("variant_protected_input_changed")
        if recipe["patch_order"] == "disjoint":
            normalized = {name.casefold() for name in names}
            if any(a == b or a.startswith(b + "/") or b.startswith(a + "/") for a in normalized for b in touched):
                raise algebra.CompositionError("composition_requires_explicit_recipe")
            if _patch_command(root, path, "--check").returncode:
                raise algebra.CompositionError("workaround_patch_failed")
            touched.update(normalized)
        patches.append((path, names))
    shutil.copytree(root, target)
    previous = original
    for patch, names in patches:
        if _patch_command(target, patch).returncode:
            raise algebra.CompositionError("workaround_patch_failed")
        current = tree_manifest(target)
        for path, before, after in tree_delta(previous, current):
            if _protected_path(path, protected):
                raise algebra.CompositionError("variant_protected_input_changed")
            directory = (before or after)[0] == "directory"
            if ((not directory and path not in names) or (before and after and before[:2] != after[:2])
                    or (before is None and after[1])):
                raise algebra.CompositionError("variant_unsafe_tree")
        previous = current
    if previous == original:
        raise algebra.CompositionError("workaround_not_isolable")
    return previous


def _variant_record(group: dict, role: str, original: list, tree: list) -> dict:
    delta = tree_delta(original, tree)
    basis = {
        "role": role, "recipe_sha256": group["recipe_sha256"] if role == "without" else None,
        "variant_tree_sha256": digest(tree), "effective_diff_sha256": digest(delta),
        "changed_files": [path for path, before, after in delta if (before or after)[0] == "file"],
    }
    return {"variant_id": digest(["keelpin.variant-tree/1", basis]), **basis}


def _git_variant(repo, base, candidate, root, target, original, lock, lock_path, members, protected):
    head = _commit_hex(candidate)
    if head == base or core.run_git(repo, ["merge-base", "--is-ancestor", base, head]).returncode != 0:
        raise algebra.CompositionError("oracle_precedence_unconfirmed")
    core.export_git_commit(repo, head, target)
    after = tree_manifest(target)
    changes = tree_delta(original, after)
    diff = core.run_git(repo, ["diff", "--no-ext-diff", "--no-renames", "--name-only", "-z", base, head, "--"], text=False)
    if diff.returncode or not diff.stdout.endswith(b"\0"):
        raise algebra.CompositionError("workaround_not_isolable")
    committed = set(diff.stdout[:-1].decode("utf-8").split("\0"))
    materialized = {path for path, before, end in changes if (before or end)[0] == "file"}
    if committed != materialized:
        raise algebra.CompositionError("variant_unsafe_tree")
    if not changes or changes == [change for change in changes if change[0] == lock_path]:
        raise algebra.CompositionError("workaround_not_isolable")
    for path, before, end in changes:
        if path == lock_path:
            candidate_lock, _ = core.load_lock_file(target / lock_path)
            reduced_lock = {**lock, "workarounds": [w for w in lock["workarounds"] if w["id"] not in members]}
            if candidate_lock != reduced_lock or not before or not end or before[:2] != end[:2]:
                raise algebra.CompositionError("variant_protected_input_changed")
        elif (_protected_path(path, protected) or before and end and before[:2] != end[:2]
              or before is None and end[1]):
            raise algebra.CompositionError("variant_protected_input_changed")
    for prop in lock["properties"]:
        fixture = prop["fixture"]
        _, _, reason = core._delete_pinned_path(root, fixture["path"], fixture["sha256"], "fixture")
        if reason:
            raise algebra.CompositionError("oracle_precedence_unconfirmed")
    return after


def _materialize(root: Path, scratch: Path, lock: dict, lock_path: str, plan: dict, groups: list,
                 *, repo=None, base=None, args=None):
    original = tree_manifest(root)
    baseline = _variant_record({}, "with", original, original)
    protected = _protected(lock, lock_path, plan)
    def materialize(group):
        git_ref = group["without_snapshot"]
        sid = group["removal_set_id"]
        target = scratch / ("variant-" + sid.removeprefix("sha256:")) if git_ref or group["recipe"]["patches"] else root
        try:
            if git_ref:
                tree = _git_variant(repo, base, git_ref, root, target, original, lock, lock_path, group["members"], protected)
            else:
                tree = _patch_variant(root, target, group["recipe"], protected, original) if target != root else original
            outcome = (target, _variant_record(group, "without", original, tree), None)
        except algebra.CompositionError as exc:
            outcome = (None, None, str(exc))
        except (core.KeelpinError, OSError, UnicodeError, subprocess.TimeoutExpired):
            outcome = (None, None, "variant_protected_input_changed" if git_ref else "workaround_patch_failed")
        return sid, outcome

    return baseline, dict(core._execution_map(args, 1, materialize, groups) if args else map(materialize, groups))


def _artifact_scope(scope: dict) -> dict:
    coords = scope["requested"] + scope["controls"]
    return {
        "supported_versions": sorted({c[3] for c in coords}),
        "environments": sorted({c[1] for c in coords}),
    }


def _variants(baseline: dict, material: dict) -> list:
    records = {baseline["variant_id"]: baseline}
    records.update({v["variant_id"]: v for _, v, _ in material.values() if v is not None})
    return [records[k] for k in sorted(records)]


def _result(raw: dict, scratch: Path, cache: Path | None) -> dict:
    if raw.get("ok"):
        try:
            wire = jcs_bytes(raw["value"])
            if any(os.fsencode(path) in wire for path in (scratch, cache) if path):
                raise ValueError("ephemeral path")
        except (ValueError, KeyError, OverflowError, RecursionError):
            return {"ok": False, "error_kind": "non_canonical_output"}
        # Diagnostics in fixture detail are not experimental observations.
        return {"ok": True, "value": raw["value"]}
    kind = raw.get("error_kind")
    if kind == "runtime_exception":
        name = raw.get("error_type")
        return {"ok": False, "error_kind": kind,
                "error_type": name if isinstance(name, str) and name.isidentifier() and len(name) <= 120 else "Exception"}
    return {"ok": False, "error_kind": kind if kind in RESULT_ERRORS else "fixture_execution_error"}


def _collapse(repeats: list) -> dict:
    if all(jcs_bytes(rep) == jcs_bytes(repeats[0]) for rep in repeats[1:]):
        return repeats[0]
    return {"ok": False, "error_kind": "observation_unstable"}


def _obs_basis(coordinate, variant: dict, selector: dict, prop: dict, protocol: dict, artifacts: list) -> dict:
    _, env, pid, version = coordinate
    return {
        "variant_id": variant["variant_id"], "version": version, "environment": env, "property_id": pid,
        "fixture_sha256": prop["fixture"]["sha256"], "entrypoint": selector["entrypoint"],
        "inputs_sha256": digest(prop["inputs"]), "environment_sha256": digest(selector["env"]),
        "target_sha256": artifacts[0]["actual_sha256"],
        "closure_sha256": digest(algebra.sorted_json([
            [a["role"], a["package"], a["version"], a["filename"], a["actual_sha256"], a.get("install_path")]
            for a in artifacts
        ])), "protocol_sha256": digest(protocol),
    }


def _physical_key(basis: dict, tree_id: str, repeat: int) -> str:
    experiment = {k: v for k, v in basis.items() if k != "variant_id"}
    return digest(["keelpin.physical-observation/1", tree_id, experiment, repeat])


def _classify(prop: dict, with_obs: dict, without_obs: dict) -> tuple:
    return core.classify_cell(prop["comparison"], _collapse(with_obs["repeats"]), _collapse(without_obs["repeats"]))


def _cell(coordinate, prop: dict, reason: str | None, with_obs=None, without_obs=None) -> dict:
    sid, eid, pid, version = coordinate
    if reason is None:
        status, change, reason, before, after = _classify(prop, with_obs, without_obs)
    else:
        status, change = STATUSES[2], "none"
        before = after = {"holds": None, "observed": None}
    return {
        "removal_set_id": sid, "version": version, "environment": eid, "property_id": pid,
        "status": status, "change_kind": change, "reason": reason,
        "with_observation_ref": with_obs["observation_id"] if with_obs else None,
        "without_observation_ref": without_obs["observation_id"] if without_obs else None,
        "with_attempted": with_obs is not None, "without_attempted": without_obs is not None,
        "with_observed": before["holds"] is not None, "without_observed": after["holds"] is not None,
        "with_holds": before["holds"], "without_holds": after["holds"],
        "with_value": before["observed"], "without_value": after["observed"],
    }


def _coordinate(row: dict) -> list[str]:
    return [row["removal_set_id"], row["environment"], row["property_id"], row["version"]]


def _coordinates(rows: list) -> list:
    return [_coordinate(row) for row in rows]


def _counts(rows: list) -> dict:
    return {status: sum(r["status"] == status for r in rows) for status in STATUSES}


def _overall(counts: dict) -> str:
    return STATUSES[1] if counts[STATUSES[1]] else STATUSES[2] if counts[STATUSES[2]] or not counts[STATUSES[0]] else STATUSES[0]


def _has_behavior_diff(row: dict) -> bool:
    return (row["with_observed"] and row["without_observed"]
            and (row["with_holds"] != row["without_holds"] or jcs_bytes(row["with_value"]) != jcs_bytes(row["without_value"])))


def _summary(lock: dict, lock_sha: str, consumer: dict, plan: dict, groups: list, scope: dict, matrix: list,
             bindings: dict, controls: list, sentinels: list):
    conclusive = _coordinates([row for row in matrix if row["status"] != STATUSES[2]])
    unverified = _coordinates([row for row in matrix if row["status"] == STATUSES[2]])
    executed = _coordinates([row for row in matrix if row["with_attempted"] and row["without_attempted"]])
    missing = sorted(set(map(tuple, scope["required"])) - set(map(tuple, conclusive)))
    relations = {**scope, "executed": executed, "conclusive": conclusive, "unverified": unverified,
                 "required_missing": list(map(list, missing))}
    coverage = {**relations, "counts": {key: len(relations[key]) for key in (
        "declared", "pinned", "required", "requested", "excluded", "executed", "conclusive", "unverified", "required_missing",
    )}, "policy_coverage": "complete" if conclusive and not missing and not scope["required_but_unsupported"] else "incomplete"}
    summaries, drafts = [], []
    activation_required = plan["request"]["activation_requirement"] == algebra.REQUIREMENT
    props = {p["id"]: p for p in lock["properties"]}
    for group in groups:
        sid = group["removal_set_id"]
        rows = [r for r in matrix if r["removal_set_id"] == sid]
        counts = _counts(rows)
        status = _overall(counts)
        variant, composition_error = bindings[sid]
        materialized = variant is not None
        signals = [r for r in rows if _has_behavior_diff(r)]
        control_rows = [r for r in controls if r["removal_set_id"] == sid]
        sentinel_rows = [r for r in sentinels if r["removal_set_id"] == sid]
        control_matches = [r for r in control_rows if r["with_holds"] is True and r["without_holds"] is False
                           and r["status"] == STATUSES[1]]
        sentinel_matches = [r for r in sentinel_rows if r["sentinel_matched"]]
        control_failed = bool(plan["request"]["control_versions"]) and (
            not control_rows or len(control_matches) != len(control_rows))
        assessment = ("selector_not_materialized" if not materialized else
                      "control_expectation_failed" if control_failed else
                      "witnessed_by_output_diff" if signals else "witnessed_by_control_pin" if control_matches else
                      "witnessed_by_fixture_sentinel" if sentinel_matches else "unobserved_activation")
        activation = {
            "materialization": "verified" if materialized else "unverified",
            "delivery": "verified" if executed and any(c[0] == sid for c in executed) else "unverified",
            "attribution": "single" if len(group["members"]) == 1 else "joint_only",
            "assessment": assessment,
            "observations": [{"kind": kind, "coordinate": coord} for kind, sequence in (
                ("output_difference", signals), ("positive_control", control_matches), ("fixture_sentinel", sentinel_matches),
            ) for coord in _coordinates(sequence)],
            "policy_satisfied": not control_failed and (not activation_required or bool(signals or control_matches or sentinel_matches)),
        }
        removal = ("not_supported" if status == STATUSES[1] else "not_established" if status == STATUSES[2] else
                   "supported_on_tested_matrix" if activation["policy_satisfied"] and
                   (signals or control_matches or sentinel_matches) else "preserved_activation_unobserved")
        eligible = (status == STATUSES[0] and materialized and not any(c[0] == sid for c in missing)
                    and not any(r["reason"] == SKIP for r in control_rows + sentinel_rows)
                    and activation["policy_satisfied"] and bool(group["members"]) and not group["without_snapshot"])
        witnesses = [{
            "version": r["version"], "environment": r["environment"], "property_id": r["property_id"],
            "inputs": props[r["property_id"]]["inputs"], "with_observed": r["with_value"],
            "without_observed": r["without_value"], "reason": r["reason"],
        } for r in rows if r["status"] == STATUSES[1]]
        controlled = [key for sel in group["recipe"]["selectors"].values() if sel["kind"] == "env_vars"
                      for key in sel["with"].keys() | sel["without"].keys()]
        selector_problems = sorted({row["reason"] for row in rows if row["reason"] in SELECTOR_PROBLEMS})
        summaries.append({
            "removal_set_id": sid, "members": group["members"], "label": group["label"], "origin": group["origin"],
            "baseline_context_digest": group["baseline_context_digest"],
            "composition": {"status": "resolved" if materialized and not selector_problems else "unresolved",
                            "reason": composition_error, "selector_problems": selector_problems,
                            "recipe_sha256": group["recipe_sha256"],
                            "independent_selectability": "not_established" if len(set(controlled)) < len(controlled)
                            else "no_selector_alias_detected"},
            "without_variant_id": variant, "status": status, "counts": counts,
            "preserved_on_tested_matrix": status == STATUSES[0], "removal_assessment": removal,
            "draft_eligible": eligible, "blocking_witnesses": witnesses, "activation": activation,
        })
        if eligible:
            draft = {**lock, "workarounds": [w for w in lock["workarounds"] if w["id"] not in group["members"]]}
            drafts.append({"removal_set_id": sid, "basis_lock_sha256": lock_sha,
                           "basis_snapshot": consumer["snapshot"], "without_variant_id": variant,
                           "relationship": "alternative", **algebra.AUTHORITY, "draft_lock_sha256": digest(draft),
                           "draft": draft})
    counts = _counts(matrix)
    overall = _overall(counts)
    check = (STATUSES[2] if overall == STATUSES[0] and (coverage["policy_coverage"] != "complete"
             or not all(s["activation"]["policy_satisfied"] for s in summaries)) else overall)
    preserved = sum(s["removal_assessment"] == "supported_on_tested_matrix" for s in summaries)
    sets_assessment = ("all_requested_sets_supported" if preserved == len(groups) else
                       "some_requested_sets_supported" if preserved else
                       "no_requested_sets_supported" if all(s["status"] == STATUSES[1] for s in summaries)
                       else "not_established")
    summary = {"overall_status": overall, "check_status": check, "sets_assessment": sets_assessment,
               "total_cells": len(matrix), "counts": counts}
    return summary, coverage, summaries, drafts


def _limitations(lock: dict, groups: list, sets: list, protocol: dict) -> list[str]:
    limits = [
        *core._runtime_limitations(lock["ecosystem"], delete=True, bwrap=protocol["isolation_mode"] == core.BWRAP_MODES[0]),
        "Only exact executed removal sets and tested cases are evidenced; drafts are alternatives, not cumulative.",
        "Materialization and selector delivery do not establish causal isolation.",
    ]
    if any(s["activation"]["assessment"] == "unobserved_activation" for s in sets):
        limits.append("Equal observations do not distinguish a superfluous workaround, inert selector, or non-discriminating input.")
    if any(any(sel["kind"] == "entrypoints" for sel in g["recipe"]["selectors"].values())
           or g["recipe"]["property_entrypoints"] for g in groups):
        limits.append("Two fixture entrypoints are not proven to differ only in the workaround.")
    if any(g["without_snapshot"] for g in groups):
        limits.append("Git removal evidence applies to the complete changed-file set, not just the named workaround.")
    if any(s["activation"]["observations"] for s in sets):
        limits.append("Activation witnesses apply only to their exact coordinates; fixture sentinels are consumer testimony.")
    return limits


def _sentinel_spec(plan: dict, prop: dict, channel: str) -> tuple[dict, dict | None]:
    if channel != "sentinel":
        return prop, None
    expected = next(item for item in plan["request"]["sentinels"] if item["property_id"] == prop["id"])
    return {**prop, "comparison": {"mode": "exact_match", "expected": expected["expected_with"]}}, expected


def _sentinel_row(row: dict, sentinel: dict | None) -> dict:
    if sentinel:
        row["sentinel_matched"] = (row["with_holds"] is True and row["without_observed"]
                                   and jcs_bytes(row["without_value"]) == jcs_bytes(sentinel["expected_without"]))
    return row


def _preserving_subset(groups: list[dict], matrix: list[dict]) -> list[str]:
    singletons = {g["removal_set_id"]: g["members"][0] for g in groups if g["origin"] == "single"}
    outcomes = {sid: set() for sid in singletons}
    for row in matrix:
        if row["removal_set_id"] in outcomes:
            outcomes[row["removal_set_id"]].add(row["status"])
    if not any(STATUSES[1] in statuses for statuses in outcomes.values()):
        return []
    return sorted(singletons[sid] for sid, statuses in outcomes.items() if statuses == {STATUSES[0]})


def _run_matrix(args, lock, plan, groups, scope, root, scratch, cache, baseline, material, states,
                artifacts, protocol, sandbox, info, lock_path):
    node = lock["ecosystem"] == "node"
    runner = scratch / ("runner.mjs" if node else "runner.py")
    runner.write_text(core.runtime.NODE_RUNNER_CODE if node else core.runtime.PYTHON_RUNNER_CODE, encoding="utf-8")
    prop_map = {p["id"]: p for p in lock["properties"]}
    group_map = {g["removal_set_id"]: g for g in groups}
    invalid = set(map(tuple, scope["required_but_unsupported"]))
    observations = {}
    physical = {}
    stages = {}
    rows = {channel: [] for channel in ("support", "control", "sentinel")}
    def questions_for(relation, sid=None):
        return [(channel, coord) for channel, field in (
            ("support", "requested"), ("control", "controls"), ("sentinel", "sentinels"),
        ) for coord in relation[field] if sid is None or coord[0] == sid]

    artifact_groups = core._delete_artifact_groups(lock, _artifact_scope(scope))
    records = dict(zip(dict.fromkeys(item for keys in artifact_groups.values() for item in keys), artifacts))

    def plan_cell(channel, coord):
        sid, eid, pid, version = coord
        prop, sentinel = _sentinel_spec(plan, prop_map[pid], channel)
        fix = prop["fixture"]
        target, variant, material_error = material[sid]
        _, _, fixture_error = core._delete_pinned_path(root, fix["path"], fix["sha256"], "fixture")
        state = states[version, eid]
        reason = "required_but_unsupported" if tuple(coord) in invalid else (material_error or state["reason"] or fixture_error)
        selectors = None
        if not reason:
            try:
                selectors = algebra.cell_selectors(lock, plan, group_map[sid], eid, pid)
            except algebra.CompositionError as exc:
                reason = str(exc)
        if reason:
            return prop, sentinel, reason, []
        sides = []
        for side, consumer, record in (("with", root, baseline), ("without", target, variant)):
            selector = ({**selectors[side], "entrypoint": sentinel["entrypoint"]} if sentinel else selectors[side])
            artifact_set = [records[key] for key in artifact_groups[version, eid]]
            basis = _obs_basis(coord, record, selector, prop, protocol, artifact_set)
            tree_id = record["variant_tree_sha256"]
            options = {
                "vpy": state["vpy"], "runner_script": runner, "consumer_root": consumer,
                "fixture_abs": consumer / fix["path"], "entrypoint": selector["entrypoint"], "inputs": prop["inputs"],
                "env_vars": selector["env"], "scratch_root": scratch, "sandbox": sandbox,
                "timeout_seconds": protocol["timeout_override"] or fix.get("timeout_seconds", 30),
            }
            if node:
                options["node_exe"] = info["executable"]
                stage_key = tree_id, basis["closure_sha256"]
                if stage_key not in stages:
                    stages[stage_key] = NodeStage(consumer, state["vpy"] / "node_modules", scratch,
                                                  lambda path: digest(tree_manifest(path)),
                                                  sandboxed=sandbox["available"])
                stage = stages[stage_key]
            else:
                stage = None
            sides.append((basis, stage, options, [_physical_key(basis, tree_id, index)
                                                  for index in range(protocol["repeats"])]))
        return prop, sentinel, None, sides

    def run_node(spec):
        stage, options = spec
        eco = lock["ecosystem"]
        run_fn = (
            core.run_cargo_fixture_once if eco == "cargo"
            else core.run_cli_fixture_once if eco == "cli"
            else core.run_fixture_once
        )
        try:
            if stage is None:
                if sandbox["available"]:
                    raw = run_fn(**options, readonly_stage=True)
                else:
                    with tempfile.TemporaryDirectory(prefix="python-stage-", dir=scratch) as directory:
                        source = options["consumer_root"]
                        isolated = Path(directory) / "consumer"
                        shutil.copytree(source, isolated)
                        raw = run_fn(**(options | {"consumer_root": isolated,
                            "fixture_abs": isolated / options["fixture_abs"].relative_to(source)}))
            else:
                with stage.lease() as prepared:
                    raw = core.run_node_fixture_once(**options, prepared_stage=prepared)
        except (OSError, ValueError):
            raw = {"ok": False, "error_kind": "fixture_execution_error"}
        return _result(raw, scratch, cache)

    def run_questions(questions):
        stopped = False
        wave_size = WAVE_SIZE if args.fail_fast else max(1, len(questions))
        for start in range(0, len(questions), wave_size):
            wave = questions[start:start + wave_size]
            if stopped:
                for channel, coord in wave:
                    prop, sentinel = _sentinel_spec(plan, prop_map[coord[2]], channel)
                    rows[channel].append(_sentinel_row(_cell(coord, prop, SKIP), sentinel))
                continue
            plans = [plan_cell(channel, coord) for channel, coord in wave]
            pending = {}
            for _, _, _, sides in plans:
                for _, stage, options, keys in sides:
                    for key in keys:
                        if key not in physical:
                            pending.setdefault(key, (stage, options))
            physical.update(zip(pending, core._execution_map(args, 1, run_node, list(pending.values()))))
            for (channel, coord), (prop, sentinel, reason, sides) in zip(wave, plans):
                obs = []
                for basis, _, _, keys in sides:
                    results = [physical[key] for key in keys]
                    oid = digest(["keelpin.observation/1", basis, results])
                    record = {"observation_id": oid, "specification": basis, "repeats": results}
                    observations[oid] = record
                    obs.append(record)
                row = _sentinel_row(_cell(coord, prop, reason, *obs), sentinel)
                rows[channel].append(row)
                stopped |= args.fail_fast and channel == "support" and row["status"] == STATUSES[1]

    try:
        run_questions(questions_for(scope))
        if not (args.fail_fast or args.remove_set or args.removal_plan or args.without_ref):
            members = _preserving_subset(groups, rows["support"])
            if len(members) > 1:
                # Bind the follow-up as an exact question before running the new variant.
                request = plan["request"] | {"removal_sets": [
                    *plan["request"]["removal_sets"], {"members": members, "origin": "joint_all"},
                ]}
                plan, groups, scope = algebra.compile_plan(lock, request)
                plan["source_sha256"] = None
                followup, = [g for g in groups if g["removal_set_id"] not in group_map]
                sid = followup["removal_set_id"]
                group_map[sid] = followup
                invalid.update(map(tuple, scope["required_but_unsupported"]))
                _, addition = _materialize(root, scratch, lock, lock_path, plan, [followup], args=args)
                material.update(addition)
                run_questions(questions_for(scope, sid))
                for channel in rows.values():
                    channel.sort(key=_coordinate)
    finally:
        for stage in stages.values():
            stage.close()
    diagnostics = {"physical_invocations": len(physical), "node_modules_copies": sum(s.copies for s in stages.values())}
    return plan, groups, scope, rows, [observations[k] for k in sorted(observations)], diagnostics


def _report_scope(lock: dict, plan: dict, scope: dict) -> dict:
    return {
        "quantifier": "tested_cases", "ecosystem": lock["ecosystem"], "package_manager": lock["package_manager"],
        "dependency": lock["dependency"]["name"], "declared_support_spec": plan["request"]["declared_support_spec"],
        "sampling_strategy": {"kind": "explicit_pins", "pins": scope["declared_in_lock"]["versions"],
                              "inventory_digest": None, "exhaustiveness": "not_established"},
    }


def _core_digest(report: dict) -> str:
    return digest({k: v for k, v in report.items()
                   if k not in {"evidence_core_digest", "verifier", "disposition", "execution_diagnostics"}})


def execute(args) -> tuple[dict, int, dict]:
    if getattr(args, "_scheduler", None) is not None:
        return _execute_scheduled(args)
    with scheduler(args.jobs if args.jobs is not None else 1) as pool:
        args = copy_args(args, pool)
        return _execute_scheduled(args)


def copy_args(args, pool):
    from argparse import Namespace

    return Namespace(**(vars(args) | {"_scheduler": pool}))


def _execute_scheduled(args) -> tuple[dict, int, dict]:
    repo = args.repo.resolve()
    algebra.require(repo.is_dir(), "consumer repository directory not found")
    lock_path = Path(os.path.abspath(repo / args.lock))
    local = lock_path.is_relative_to(repo)
    rel = lock_path.relative_to(repo).as_posix() if local else lock_path.name
    core._assert_outside_repo(Path(tempfile.gettempdir()).resolve(), repo, "scratch directory")
    if args.out:
        core._assert_outside_repo(args.out, repo, "--out")
        algebra.require(args.out.resolve() != lock_path.resolve() and
                        (args.removal_plan is None or args.out.resolve() != args.removal_plan.resolve())
                        and not (args.out.is_file() and args.out.stat().st_nlink > 1), "output overlaps a protected input")
    cache = args.cache_dir.resolve() if args.cache_dir else None
    if cache:
        core._assert_outside_repo(cache, repo, "--cache-dir")
        algebra.require(not cache.exists() or cache.is_dir(), "--cache-dir must be a directory")
    find_links = [p.resolve() for p in args.find_links]
    algebra.require(all(p.is_dir() for p in find_links), "--find-links must point to a directory")
    algebra.require(args.repeats > 0 and (args.timeout is None or args.timeout > 0), "--repeats and --timeout must be >= 1")
    algebra.require(core._fixtures_directory(args) is None, "delete-check/2 requires snapshot-bound fixtures")
    if local and args.snapshot_ref:
        sha = core.resolve_git_commit(repo, args.snapshot_ref)
        result = core.run_git(repo, ["cat-file", "blob", f"{sha}:{rel}"], text=False)
        algebra.require(result.returncode == 0, "missing lock in snapshot")
        lock, lock_sha = core.parse_lock_bytes(result.stdout)
        ref = sha
    else:
        lock, lock_sha = core.load_lock_file(lock_path)
        ref = args.snapshot_ref
    eco = lock["ecosystem"]
    node = eco == "node"
    request, source_bytes = _request(args, lock)
    plan, groups, scope = algebra.compile_plan(lock, request)
    plan["source_sha256"] = core.sha256_bytes(source_bytes) if source_bytes is not None else None
    git_variants = any(g["without_snapshot"] for g in groups)
    algebra.require(not git_variants or bool(ref and local), "Git variants require --snapshot-ref and a base-commit lock")
    info = core._inspect_runtime(args, eco)
    sandbox = core._sandbox_probe(args.sandbox)
    if node:
        rt_ver, pm_ver = info["node_version"], info["npm_version"] or "unavailable"
        iso_pair = (core.NODE_ISOLATION_MODE, core.NODE_NETWORK_MODE)
        installer_proto = "npm_verified_tarballs/1"
    elif eco == "cargo":
        rt_ver, pm_ver = info["cargo_version"], info["rustc_version"] or "unavailable"
        iso_pair = (core.CARGO_ISOLATION_MODE, core.CARGO_NETWORK_MODE)
        installer_proto = "cargo_verified_crates/1"
    elif eco == "cli":
        rt_ver, pm_ver = info["cli_runtime_version"], "cli"
        iso_pair = (core.CLI_ISOLATION_MODE, core.CLI_NETWORK_MODE)
        installer_proto = "cli_pinned_binaries/1"
    else:
        rt_ver, pm_ver = info["version_str"], info["pip_version"] or "unavailable"
        iso_pair = ("disposable_venv", "blocked_python_level")
        installer_proto = "pip_verified_wheels/1"
    protocol = {
        "schema": "keelpin.observation-protocol/1", "runtime_version": rt_ver,
        "platform": f"{info['platform']}-{info.get('machine', platform.machine())}",
        "package_manager_version": pm_ver,
        "isolation_mode": core.BWRAP_MODES[0] if sandbox["available"] else iso_pair[0],
        "network_access": core.BWRAP_MODES[1] if sandbox["available"] else iso_pair[1],
        "installer_protocol": installer_proto,
        "runner_sha256": core.sha256_bytes((core.runtime.NODE_RUNNER_CODE if node else core.runtime.PYTHON_RUNNER_CODE).encode()),
        "repeats": args.repeats, "timeout_override": args.timeout,
    }
    with tempfile.TemporaryDirectory(prefix="keelpin-removal-") as directory:
        scratch = Path(directory).resolve()
        with snapshot(repo, ref, node, scratch) as (root, kind, snap):
            if local:
                _, actual, error = core._delete_pinned_path(root, rel, lock_sha, "lock")
                algebra.require(error is None and actual == lock_sha, "snapshot lock path is not a matching regular file")
            try:
                baseline, material = _materialize(root, scratch, lock, rel, plan, groups,
                                                  repo=repo, base=_commit_hex(snap) if snap else None, args=args)
            except algebra.CompositionError as exc:
                raise core.KeelpinError(str(exc)) from exc
            tree_id = baseline["variant_tree_sha256"]
            consumer = {
                "snapshot_kind": kind, "snapshot": snap or tree_id, "snapshot_tree_sha256": tree_id,
                "lock_path": rel, "lock_source": ("base_commit" if ref else "working_tree") if local else "external_file",
                "lock_sha256": lock_sha,
                "oracle_precedes_change": git_variants and all(
                    material[g["removal_set_id"]][1] for g in groups if g["without_snapshot"]
                ),
            }
            cap = _artifact_scope(scope)
            scratch_manifest = dict(protocol)
            if cap["supported_versions"]:
                artifacts, states = core._delete_prepare_venvs(
                    args, lock, cap, root, scratch, find_links, cache, scratch_manifest, info,
                )
            else:
                artifacts, states = [], {}
            plan, groups, scope, rows, observations, diagnostics = _run_matrix(
                args, lock, plan, groups, scope, root, scratch, cache, baseline, material,
                states, artifacts, protocol, sandbox, info, rel,
            )
            if collector := getattr(args, "_diagnostic_collector", None):
                collector(lock, plan, groups, root, scratch, material, states, sandbox, info)
            variants = _variants(baseline, material)
    bindings = {k: (v["variant_id"] if v else None, error) for k, (_, v, error) in material.items()}
    matrix, controls, sentinels = (rows[channel] for channel in ("support", "control", "sentinel"))
    summary, coverage, sets, drafts = _summary(lock, lock_sha, consumer, plan, groups, scope, matrix, bindings, controls, sentinels)
    partial = any(row["reason"] == SKIP for channel in rows.values() for row in channel)
    report = {
        "schema": SCHEMA, "mode": "delete-check", "completion_state": "partial" if partial else "completed",
        "disposition": "generated" if args.out else "ephemeral", "owner_decision": None, "action_authority": "none",
        "consumer": consumer, "scope": _report_scope(lock, plan, scope), "plan": plan,
        "summary": summary, "coverage": coverage, "removal_sets": sets, "proposed_lock_drafts": drafts,
        "variants": variants, "observations": observations, "matrix": matrix,
        "activation_control_matrix": controls, "sentinel_matrix": sentinels,
        "artifacts": artifacts, "execution_manifest": protocol,
        "execution_diagnostics": {**diagnostics, "logical_cells": len(matrix),
                                  "jobs": args.jobs, "fail_fast": args.fail_fast,
                                  "termination_reason": "fail_fast" if partial else None,
                                  "cache_used": scratch_manifest.get("cache_used", False)},
        "limitations": _limitations(lock, groups, sets, protocol), "verifier": {"checked": True, "ok": True, "errors": []},
    }
    report["evidence_core_digest"] = _core_digest(report)
    errors = verify_delete_v2(report, lock, lock_sha)
    if errors:
        raise core.KeelpinError("delete-check/2 self-verification failed: " + "; ".join(errors))
    return report, {STATUSES[0]: 0, STATUSES[1]: 2, STATUSES[2]: 1}[summary["check_status"]], lock


def _structural(report: dict, lock: dict, lock_sha: str):
    plan, groups, scope = algebra.compile_plan(lock, report["plan"]["request"])
    source = report["plan"]["source_sha256"]
    algebra.require(source is None or algebra.is_digest(source), "invalid external removal-plan digest")
    plan["source_sha256"] = source
    algebra.require(jcs_bytes(plan) == jcs_bytes(report["plan"]), "noncanonical or mismatched removal plan")
    consumer = report["consumer"]
    algebra.require(set(consumer) == {"snapshot_kind", "snapshot", "snapshot_tree_sha256", "lock_path",
                                     "lock_source", "lock_sha256", "oracle_precedes_change"}
                    and consumer["lock_sha256"] == lock_sha and algebra.portable_path(consumer["lock_path"])
                    and algebra.is_digest(consumer["snapshot_tree_sha256"]), "invalid consumer/lock binding")
    if consumer["snapshot_kind"] == "directory_tree":
        algebra.require(consumer["snapshot"] == consumer["snapshot_tree_sha256"]
                        and consumer["lock_source"] in {"working_tree", "external_file"}, "invalid directory snapshot")
    else:
        algebra.require(consumer["snapshot_kind"] == "git_commit" and _commit_hex(consumer["snapshot"])
                        and consumer["lock_source"] in {"base_commit", "external_file"}, "invalid git snapshot")
    git_groups = [g for g in groups if g["without_snapshot"]]
    algebra.require(not git_groups or (consumer["snapshot_kind"] == "git_commit"
                    and consumer["lock_source"] == "base_commit"), "git variants require an immutable base-commit oracle")
    algebra.require(jcs_bytes(report["scope"]) == jcs_bytes(_report_scope(lock, plan, scope)), "invalid scope")
    protocol = report["execution_manifest"]
    algebra.require(set(protocol) == {"schema", "runtime_version", "platform", "package_manager_version", "isolation_mode",
                                      "network_access", "repeats", "timeout_override", "installer_protocol", "runner_sha256"}
                    and protocol["schema"] == "keelpin.observation-protocol/1"
                    and type(protocol["repeats"]) is int and protocol["repeats"] > 0
                    and (protocol["timeout_override"] is None or type(protocol["timeout_override"]) is int
                         and protocol["timeout_override"] > 0), "invalid observation protocol")
    eco = lock["ecosystem"]
    node = eco == "node"
    expected_installer = {
        "node": "npm_verified_tarballs/1",
        "cargo": "cargo_verified_crates/1",
        "cli": "cli_pinned_binaries/1",
    }.get(eco, "pip_verified_wheels/1")
    algebra.require(protocol["installer_protocol"] == expected_installer
                    and protocol["runner_sha256"] == core.sha256_bytes(
                        (core.runtime.NODE_RUNNER_CODE if node else core.runtime.PYTHON_RUNNER_CODE).encode()
                    ), "unknown runner or installer protocol")
    modes = {
        "node": {(core.NODE_ISOLATION_MODE, core.NODE_NETWORK_MODE)},
        "cargo": {(core.CARGO_ISOLATION_MODE, core.CARGO_NETWORK_MODE)},
        "cli": {(core.CLI_ISOLATION_MODE, core.CLI_NETWORK_MODE)},
    }.get(eco, {("disposable_venv", "blocked_python_level")})
    algebra.require((protocol["isolation_mode"], protocol["network_access"]) in modes | {core.BWRAP_MODES},
                    "invalid isolation/network pair")
    variants = {v["variant_id"]: v for v in report["variants"]}
    algebra.require(list(variants) == sorted(variants) and len(variants) == len(report["variants"]), "duplicate variants")
    baseline = None
    for vid, row in variants.items():
        spec = {k: v for k, v in row.items() if k != "variant_id"}
        algebra.require(set(spec) == {"role", "recipe_sha256", "variant_tree_sha256", "effective_diff_sha256", "changed_files"}
                        and vid == digest(["keelpin.variant-tree/1", spec])
                        and algebra.is_digest(spec["variant_tree_sha256"]) and algebra.is_digest(spec["effective_diff_sha256"])
                        and spec["changed_files"] == sorted(set(spec["changed_files"]))
                        and all(algebra.portable_path(p) for p in spec["changed_files"]), "invalid variant identity")
        if spec["role"] == "with":
            algebra.require(baseline is None and spec["recipe_sha256"] is None
                            and spec["variant_tree_sha256"] == consumer["snapshot_tree_sha256"]
                            and spec["effective_diff_sha256"] == digest([]) and not spec["changed_files"],
                            "invalid baseline tree")
            baseline = row
        else:
            algebra.require(spec["role"] == "without" and algebra.is_digest(spec["recipe_sha256"]), "invalid variant role")
    algebra.require(baseline is not None, "missing baseline variant")
    bindings = {}
    algebra.require(len(report["removal_sets"]) == len(groups), "missing or extra removal sets")
    protected = _protected(lock, consumer["lock_path"], plan)
    for group, row in zip(groups, report["removal_sets"]):
        vid = row["without_variant_id"]
        error = row["composition"]["reason"]
        if vid is None:
            algebra.require(error in VARIANT_PROBLEMS and bool(group["recipe"]["patches"] or group["without_snapshot"]),
                            "invalid unresolved variant")
        else:
            variant = variants[vid]
            algebra.require(error is None and variant["role"] == "without"
                            and variant["recipe_sha256"] == group["recipe_sha256"]
                            and not any(_protected_path(p, protected) for p in variant["changed_files"]
                                        if not (group["without_snapshot"] and p == consumer["lock_path"])),
                            "invalid removal variant binding")
            if not group["recipe"]["patches"] and not group["without_snapshot"]:
                algebra.require(variant["variant_tree_sha256"] == baseline["variant_tree_sha256"]
                                and variant["effective_diff_sha256"] == digest([]) and not variant["changed_files"],
                                "selector changed declared material tree")
        bindings[group["removal_set_id"]] = (vid, error)
    algebra.require(consumer["oracle_precedes_change"] is (
        bool(git_groups) and all(bindings[g["removal_set_id"]][0] for g in git_groups)
    ), "invalid oracle precedence")
    algebra.require(set(variants) == {baseline["variant_id"], *(v for v, _ in bindings.values() if v)}, "unused variant")
    observations = {obs["observation_id"]: obs for obs in report["observations"]}
    algebra.require(list(observations) == sorted(observations) and len(observations) == len(report["observations"]),
                    "duplicate or unsorted observation identities")
    for oid, obs in observations.items():
        algebra.require(set(obs) == {"observation_id", "specification", "repeats"}
                        and len(obs["repeats"]) == protocol["repeats"]
                        and oid == digest(["keelpin.observation/1", obs["specification"], obs["repeats"]]),
                        "invalid observation record")
        for raw in obs["repeats"]:
            algebra.require((raw.get("ok") is True and set(raw) == {"ok", "value"})
                            or (raw.get("ok") is False and raw["error_kind"] in RESULT_ERRORS
                                and (set(raw) == {"ok", "error_kind"} and raw["error_kind"] != "runtime_exception"
                                     or set(raw) == {"ok", "error_kind", "error_type"}
                                     and raw["error_kind"] == "runtime_exception"
                                     and isinstance(raw["error_type"], str) and raw["error_type"].isidentifier()
                                     and len(raw["error_type"]) <= 120)), "invalid fixture result")
    cap = _artifact_scope(scope)
    artifact_groups = core._delete_artifact_groups(lock, cap)
    expected_artifacts = list(dict.fromkeys(item for items in artifact_groups.values() for item in items))
    artifacts = report["artifacts"]
    algebra.require(len(expected_artifacts) == len(artifacts), "artifact census mismatch")
    by_artifact = {}
    for key, record in zip(expected_artifacts, artifacts):
        role, package, version, env, filename, pinned, location = key
        actual = record["actual_sha256"]
        expected = {"version": version, "package": package, "role": role,
                    "environment": env, "filename": filename, "expected_sha256": pinned,
                    "actual_sha256": actual, "verified": actual is not None and actual == pinned,
                    **({"install_path": location} if location else {})}
        algebra.require(record == expected and (actual is None or algebra.is_digest(actual)), "invalid artifact binding")
        by_artifact[key] = record
    rows = report["matrix"]
    algebra.require(_coordinates(rows) == scope["requested"], "matrix does not match the exact requested relation")
    controls, sentinels = report["activation_control_matrix"], report["sentinel_matrix"]
    algebra.require(_coordinates(controls) == scope["controls"] and _coordinates(sentinels) == scope["sentinels"],
                    "activation matrices do not match preregistered coordinates")
    props = {p["id"]: p for p in lock["properties"]}
    group_map = {g["removal_set_id"]: g for g in groups}
    invalid = set(map(tuple, scope["required_but_unsupported"]))
    used = set()
    physical = {}
    observations_to_verify = [(coord, row, channel) for channel, field, sequence in (
        ("support", "requested", rows), ("control", "controls", controls), ("sentinel", "sentinels", sentinels),
    ) for coord, row in zip(scope[field], sequence)]
    diagnostic = report["execution_diagnostics"]
    algebra.require(set(diagnostic) == {"jobs", "logical_cells", "physical_invocations", "node_modules_copies",
                                       "cache_used", "fail_fast", "termination_reason"}
                    and type(diagnostic["fail_fast"]) is bool and type(diagnostic["cache_used"]) is bool
                    and (diagnostic["jobs"] is None or type(diagnostic["jobs"]) is int and diagnostic["jobs"] > 0)
                    and all(type(diagnostic[k]) is int and diagnostic[k] >= 0
                            for k in ("physical_invocations", "logical_cells", "node_modules_copies")),
                    "invalid execution diagnostics")
    first_regression = next((i for i, row in enumerate(rows) if row["status"] == STATUSES[1]), None)
    stop_at = ((first_regression // WAVE_SIZE + 1) * WAVE_SIZE
               if diagnostic["fail_fast"] and first_regression is not None else len(observations_to_verify))
    partial = stop_at < len(observations_to_verify)
    algebra.require(report["completion_state"] == ("partial" if partial else "completed")
                    and diagnostic["termination_reason"] == ("fail_fast" if partial else None),
                    "invalid completion state or termination reason")
    algebra.require([i for i, (_, row, _) in enumerate(observations_to_verify) if row["reason"] == SKIP]
                    == list(range(stop_at, len(observations_to_verify))), "fail-fast rows are not a canonical suffix")
    for coord, row, channel in observations_to_verify:
        sid, eid, pid, version = coord
        prop, sentinel = _sentinel_spec(plan, props[pid], channel)
        ids = [row["with_observation_ref"], row["without_observation_ref"]]
        vid, failure = bindings[sid]
        artifacts = [by_artifact[k] for k in artifact_groups[version, eid]]
        mandatory = SKIP if row["reason"] == SKIP else "required_but_unsupported" if tuple(coord) in invalid else failure
        if not mandatory:
            mandatory = next(("version_not_pinned" if a["filename"] is None else
                              "artifact_missing" if a["actual_sha256"] is None else "artifact_digest_mismatch"
                              for a in artifacts if not a["verified"]), None)
        if not mandatory:
            try:
                sides = algebra.cell_selectors(lock, plan, group_map[sid], eid, pid)
            except algebra.CompositionError as exc:
                mandatory = str(exc)
        if ids == [None, None]:
            reason = row["reason"]
            algebra.require(reason in ARTIFACT_PROBLEMS | VARIANT_PROBLEMS | SELECTOR_PROBLEMS | FIXTURE_PROBLEMS
                            | {"required_but_unsupported", SKIP}, "unrecognized unexecuted cell reason")
            algebra.require(not mandatory or reason == mandatory or
                            reason in ARTIFACT_PROBLEMS | FIXTURE_PROBLEMS and mandatory in SELECTOR_PROBLEMS,
                            "unexecuted cell hides a known cause")
            expected = _cell(coord, prop, reason)
        else:
            algebra.require(mandatory is None and all(ids), "observation on unresolved coordinate")
            obs_pair = [observations[i] for i in ids]
            for side, record, obs in zip(("with", "without"), (baseline, variants[vid]), obs_pair):
                selector = {**sides[side], "entrypoint": sentinel["entrypoint"]} if sentinel else sides[side]
                algebra.require(obs["specification"] == _obs_basis(coord, record, selector, prop, protocol, artifacts),
                                "observation does not bind to declared cell inputs")
                for index, result in enumerate(obs["repeats"]):
                    key = _physical_key(obs["specification"], record["variant_tree_sha256"], index)
                    algebra.require(jcs_bytes(result) == jcs_bytes(physical.setdefault(key, result)),
                                    "shared physical observation differs")
            used.update(ids)
            expected = _cell(coord, prop, None, *obs_pair)
        algebra.require(jcs_bytes(_sentinel_row(expected, sentinel)) == jcs_bytes(row), "cell classification mismatch")
    algebra.require(used == set(observations), "unreferenced observations")
    algebra.require(diagnostic["physical_invocations"] == len(physical) and diagnostic["logical_cells"] == len(rows),
                    "physical or logical census mismatch")
    summary, coverage, sets, drafts = _summary(lock, lock_sha, consumer, plan, groups, scope, rows, bindings, controls, sentinels)
    derived = {
        "summary": summary, "coverage": coverage, "removal_sets": sets, "proposed_lock_drafts": drafts,
        "limitations": _limitations(lock, groups, sets, protocol),
    }
    for field, value in derived.items():
        algebra.require(jcs_bytes(report[field]) == jcs_bytes(value), f"{field} mismatch")
    return plan, groups, bindings, baseline


_REPORT_FIELDS = {
    "schema", "mode", "completion_state", "disposition", "owner_decision", "action_authority",
    "consumer", "scope", "plan", "summary", "coverage", "removal_sets", "proposed_lock_drafts",
    "variants", "observations", "matrix", "activation_control_matrix", "sentinel_matrix", "artifacts", "execution_manifest",
    "execution_diagnostics", "limitations", "verifier", "evidence_core_digest",
}


def verify_delete_v2(report, lock, lock_sha, *, repo_root=None, find_links=None, fixtures_dir=None) -> list[str]:
    try:
        algebra.require(isinstance(report, dict) and set(report) == _REPORT_FIELDS and report["schema"] == SCHEMA
                        and report["mode"] == "delete-check" and report["owner_decision"] is None
                        and report["action_authority"] == "none" and report["disposition"] in ("ephemeral", "generated")
                        and report["completion_state"] in ("completed", "partial"),
                        "invalid delete-check/2 shape, authority or completion")
        algebra.require(report["verifier"] == {"checked": True, "ok": True, "errors": []},
                        "native verifier disclosure does not match verified report")
        algebra.require(fixtures_dir is None, "delete-check/2 requires snapshot-bound fixtures")
        algebra.require(not core.validate_lock_data(lock), "invalid lock/1")
        algebra.require(report["evidence_core_digest"] == _core_digest(report), "evidence core digest mismatch")
        plan, groups, bindings, baseline = _structural(report, lock, lock_sha)
        if find_links is not None:
            for row in report["artifacts"]:
                filename = row["filename"]
                path = core.find_artifact_path(find_links, filename) if filename else None
                actual = core.sha256_file(path) if path else None
                algebra.require(actual == row["actual_sha256"], f"local artifact parity mismatch: {filename}")
        if repo_root is not None:
            consumer = report["consumer"]
            ref = _commit_hex(consumer["snapshot"]) if consumer["snapshot_kind"] == "git_commit" else None
            core._assert_outside_repo(Path(tempfile.gettempdir()).resolve(), repo_root, "scratch directory")
            with tempfile.TemporaryDirectory(prefix="keelpin-removal-verify-") as directory:
                scratch = Path(directory).resolve()
                with snapshot(repo_root, ref, lock["ecosystem"] == "node", scratch) as (root, _, _):
                    if consumer["lock_source"] != "external_file":
                        _, _, reason = core._delete_pinned_path(root, consumer["lock_path"], lock_sha, "lock")
                        algebra.require(reason is None, "lock bytes differ from snapshot")
                    expected, material = _materialize(root, scratch, lock, consumer["lock_path"], plan, groups,
                                                      repo=repo_root, base=ref)
                    algebra.require(expected == baseline and _variants(expected, material) == report["variants"]
                                    and bindings == {sid: (v["variant_id"] if v else None, error)
                                                     for sid, (_, v, error) in material.items()}, "materialized variant mismatch")
                    props = {p["id"]: p for p in lock["properties"]}
                    for row in report["matrix"] + report["activation_control_matrix"] + report["sentinel_matrix"]:
                        fixture = props[row["property_id"]]["fixture"]
                        _, _, reason = core._delete_pinned_path(root, fixture["path"], fixture["sha256"], "fixture")
                        algebra.require(reason is None or not row["with_attempted"], "fixture binding mismatch")
                        if row["reason"] in FIXTURE_PROBLEMS:
                            algebra.require(reason == row["reason"], "fixture problem cannot be reproduced")
    except (core.KeelpinError, ValueError, KeyError, TypeError, AttributeError, IndexError, OSError,
            OverflowError, RecursionError, subprocess.SubprocessError) as exc:
        return [f"delete-check/2 verification: {exc}"]
    return []


def render_brief(report: dict) -> str:
    summary = report["summary"]
    title = f"{summary['check_status'].upper()} - delete-check/2 - {report['scope']['dependency'][:80]}"
    unseen = [g["label"] for g in report["removal_sets"] if g["activation"]["assessment"] == "unobserved_activation"]
    if unseen and summary["overall_status"] == STATUSES[0]:
        title += " (activation unobserved)"
    lines = [title]
    for group in report["removal_sets"]:
        if group["blocking_witnesses"]:
            witness = min(group["blocking_witnesses"], key=lambda w: (len(jcs_bytes(w["inputs"])), jcs_bytes(w)))
            compact = core._compact_json
            lines.append(f"Blocked: {{{group['label']}}} - {witness['version'][:60]} / {witness['property_id'][:100]}")
            lines.append(f"Witness: input={compact(witness['inputs'], 130)}; "
                         f"with={compact(witness['with_observed'], 75)}; without={compact(witness['without_observed'], 75)}")
            break
    if unseen:
        lines.append("Activation unobserved: " + ", ".join(unseen)[:180])
    failed = [g["label"] for g in report["removal_sets"] if g["activation"]["assessment"] == "control_expectation_failed"]
    if failed:
        lines.append("Positive control did not match: " + ", ".join(failed)[:180])
    preserved = [g["label"] for g in report["removal_sets"] if g["preserved_on_tested_matrix"]]
    if preserved:
        lines.append("Preserved on tested cases: " + " | ".join("{" + label + "}" for label in preserved)[:200])
    counts = report["coverage"]["counts"]
    lines.append(f"Coverage: {counts['conclusive']}/{counts['requested']} requested; "
                 f"{counts['excluded']} excluded; {counts['unverified']} unverified.")
    lines.append(f"Alternative drafts: {len(report['proposed_lock_drafts'])}; never cumulative.")
    text = "\n".join(lines)
    text = "".join(c if c.isprintable() or c == "\n" else "?" for c in text)
    return text.encode("utf-8")[:1430].decode("utf-8", "ignore") + "\nowner_decision: null | action_authority: none | tested_cases\n"


def render_markdown(report: dict) -> str:
    return "# Keelpin delete-check/2\n\n<pre>" + html.escape(render_brief(report)) + "</pre>\n\n" + "\n".join(
        f"<details><summary>{name}</summary>\n\n<pre>{html.escape(core.pretty_json(value))}</pre>\n\n</details>\n"
        for name, value in (("Matrix", report["matrix"]), ("Alternative drafts", report["proposed_lock_drafts"]),
                            ("Native report", report))
    )
