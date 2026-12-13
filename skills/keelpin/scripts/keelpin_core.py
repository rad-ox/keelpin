#!/usr/bin/env python3
"""Keelpin — consumer-owned behavioral lockfile CLI & native verifier.

Python 3.11+ standard library only, zero external runtime dependencies.
Scope: 24 BEHAVIOR LOCK (compare) + 23 DELETE (delete-check).
Epistemic evidence only: always owner_decision: null and action_authority: "none".
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Iterable

if __package__:
    from . import keelpin_runtime as runtime
    from .keelpin import _ENTERPRISE_COMMANDS, _import_sibling, add_command, add_evidence_commands, root_parser
else:
    import keelpin_runtime as runtime
    from keelpin import _ENTERPRISE_COMMANDS, _import_sibling, add_command, add_evidence_commands, root_parser
LOCK_SCHEMA = "keelpin.lock/1"
COMPARE_SCHEMA = "keelpin.compare/1"
DELETE_CHECK_SCHEMA = "keelpin.delete-check/1"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
DEP_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]*$")
ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
WHEEL_RE = re.compile(r"^[^/\\]+\.whl$")
TARBALL_RE = re.compile(r"^[^/\\]+\.tgz$")
NPM_NAME_RE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
SEMVER_PRERELEASE_ID = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
NPM_VERSION_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    rf"(?:-{SEMVER_PRERELEASE_ID}(?:\.{SEMVER_PRERELEASE_ID})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)
NPM_DEPENDENCY_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
NODE_ISOLATION_MODE = "npm_isolated_env_js_guard"
NODE_NETWORK_MODE = "blocked_javascript_level"
BWRAP_MODES = ("bwrap_os_sandbox_unshare_net", "blocked_os_network_namespace")
BWRAP_LIMIT = (
    "Fixture execution uses a bubblewrap OS network namespace with a read-only host filesystem "
    "and writable disposable scratch. Run only trusted fixtures; this is not a general-purpose security boundary."
)
NODE_ISOLATION_LIMIT = (
    "Isolation uses a disposable npm installation, scrubbed environment variables, and a JavaScript-level "
    "network/DNS guard for trusted consumer fixtures; it is not an OS security sandbox for untrusted code."
)

NATIVE_LOCK_FILENAMES = {
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "pipfile.lock",
    "requirements.lock",
    "requirements-lock.txt",
}
NPM_LOCK_FILENAMES = {"package-lock.json", "npm-shrinkwrap.json"}

SENSITIVE_ENV_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
)

EXIT_PRESERVATO = 0
EXIT_NON_VERIFICATO = 1
EXIT_MODIFICATO = 2
EXIT_EDITION_DENIED = runtime.EXIT_EDITION_DENIED
EXIT_ERROR = 3

VALID_STATUSES = ("preservato", "modificato", "non verificato")
VALID_CHANGE_KINDS = (
    "none",
    "regression",
    "improvement",
    "behavioral_shift",
    "changed_while_unsatisfied",
)
NON_VERIFICATO_REASONS = {
    "baseline_not_demonstrated",
    "both_sides_failed",
    "baseline_execution_error",
    "fixture_missing",
    "fixture_path_invalid",
    "fixture_digest_mismatch",
    "base_requirements_missing",
    "base_requirements_digest_mismatch",
    "version_not_pinned",
    "artifact_missing",
    "artifact_digest_mismatch",
    "artifact_abi_incompatible",
    "env_setup_failed",
    "fixture_timeout",
    "fixture_execution_error",
    "network_blocked",
    "observation_unstable",
    "environment_incompatible",
    "unattributable_consumer_change",
}
VALID_REASONS = NON_VERIFICATO_REASONS | {
    "property_preserved",
    "property_preserved_within_predicate",
    "property_regressed",
    "property_now_satisfied",
    "observation_changed",
    "observation_changed_while_predicate_held",
    "observation_changed_baseline_unsatisfied",
    "candidate_raised_exception",
}

DEFAULT_LIMITATIONS = [
    "Scope is limited to tested_cases: declared dependency versions, environments, and pinned consumer fixtures only.",
    "Isolation uses disposable venv, scrubbed environment variables, and a Python-level socket/DNS guard for trusted consumer fixtures; it is not an OS security sandbox for untrusted code.",
    "owner_decision is null and action_authority is none; this report does not authorize upgrade, merge, release, or code deletion.",
]
DELETE_LIMITATIONS = [
    *DEFAULT_LIMITATIONS,
    "Even an all-preservato matrix does not authorize code deletion; removal and lock drafts are for owner review only.",
]
DELETE_PATCH_REASONS = {
    "workaround_patch_path_invalid", "workaround_patch_missing", "workaround_patch_digest_mismatch",
    "workaround_patch_failed", "workaround_not_isolable",
}


def _runtime_limitations(ecosystem: str, *, delete: bool = False, bwrap: bool = False) -> list[str]:
    limits = list(DELETE_LIMITATIONS if delete else DEFAULT_LIMITATIONS)
    if bwrap:
        limits[1] = BWRAP_LIMIT
    elif ecosystem == "node":
        limits[1] = NODE_ISOLATION_LIMIT
    return limits


class KeelpinError(Exception):
    """Usage, configuration, or contract error (exit code 3)."""


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-canonical JSON constant not allowed: {token!r}")


def load_strict_json(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def pretty_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, indent=2) + "\n"


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def normalize_pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_safe_relative_path(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def sanitize_message(msg: str, scratch_dirs: list[Path]) -> str:
    cleaned = msg.strip().replace("\r\n", "\n")
    for sdir in scratch_dirs:
        cleaned = cleaned.replace(str(sdir), "<scratch>")
    if len(cleaned) > 300:
        cleaned = cleaned[:297] + "..."
    return cleaned


def parse_python_requires_clauses(spec: str) -> list[tuple[str, tuple[int, ...], bool]]:
    """Parse and validate PEP 440 python_requires clauses (including ~= and .*)."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("python_requires must be a non-empty string")
    raw_clauses = [c.strip() for c in spec.split(",")]
    if any(not c for c in raw_clauses):
        raise ValueError(f"empty clause in python_requires: {spec!r}")
    parsed: list[tuple[str, tuple[int, ...], bool]] = []
    for clause in raw_clauses:
        m = re.fullmatch(r"(===|~=|>=|<=|!=|==|>|<)\s*(\d+(?:\.\d+)*)(\.\*)?", clause)
        if not m:
            raise ValueError(f"invalid PEP 440 specifier clause: {clause!r}")
        op, raw_target, star = m.groups()
        has_wildcard = star is not None
        target = tuple(int(p) for p in raw_target.split("."))
        if has_wildcard and op not in ("==", "!="):
            raise ValueError(f"wildcard '.*' is only permitted with == or !=: {clause!r}")
        if op == "~=" and len(target) < 2:
            raise ValueError(f"compatible release '~=' requires at least major.minor: {clause!r}")
        parsed.append((op, target, has_wildcard))
    return parsed


def _satisfies_version_clauses(
    current: tuple[int, ...], clauses: list[tuple[str, tuple[int, ...], bool]],
) -> bool:
    for op, target, has_wildcard in clauses:
        if has_wildcard:
            prefix_len = len(target)
            cur_prefix = (current + (0,) * prefix_len)[:prefix_len]
            if op == "==" and cur_prefix != target:
                return False
            if op == "!=" and cur_prefix == target:
                return False
            continue
        if op == "~=":
            prefix = target[:-1]
            cur_prefix = (current + (0,) * len(prefix))[: len(prefix)]
            if cur_prefix != prefix:
                return False
            pad = max(len(current), len(target))
            if current + (0,) * (pad - len(current)) < target + (0,) * (pad - len(target)):
                return False
            continue
        pad = max(len(current), len(target))
        cur_p = current + (0,) * (pad - len(current))
        tgt_p = target + (0,) * (pad - len(target))
        if op == ">=" and not (cur_p >= tgt_p):
            return False
        if op == ">" and not (cur_p > tgt_p):
            return False
        if op == "<=" and not (cur_p <= tgt_p):
            return False
        if op == "<" and not (cur_p < tgt_p):
            return False
        if op in ("==", "===") and not (cur_p == tgt_p):
            return False
        if op == "!=" and not (cur_p != tgt_p):
            return False
    return True


def python_satisfies_requires(current: tuple[int, int, int], spec: str) -> bool:
    """Evaluate PEP 440 comma-separated version specifiers (supports ~= and .*)."""
    try:
        return _satisfies_version_clauses(current, parse_python_requires_clauses(spec))
    except ValueError:
        return False


def parse_node_requires_clauses(spec: str) -> list[tuple[str, tuple[int, ...], bool]]:
    try:
        clauses = parse_python_requires_clauses(spec)
    except ValueError as exc:
        raise ValueError(f"expected numeric Node release comparisons, got {spec!r}") from exc
    if any(len(target) > 3 or op == "===" for op, target, _ in clauses):
        raise ValueError("Node releases support major[.minor[.patch]] comparisons")
    return clauses


def node_satisfies_requires(current: str, spec: str) -> bool:
    match = re.fullmatch(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:\+[0-9A-Za-z.-]+)?", current)
    if not match:
        return False
    try:
        return _satisfies_version_clauses(tuple(map(int, match.groups())), parse_node_requires_clauses(spec))
    except ValueError:
        return False


def _validate_named_artifact(
    obj: Any, prefix: str, errors: list[str], *, require_env: bool, env_ids: set[str], node: bool,
) -> None:
    req = {"name", "version", "filename", "sha256"} | ({"environment"} if require_env else set())
    optional = {"install_path"} if node else set()
    if not isinstance(obj, dict) or not req <= obj.keys() <= req | optional:
        errors.append(f"{prefix} must contain exact fields: {', '.join(sorted(req))}")
        return
    if "install_path" in obj and (
        not isinstance(obj["install_path"], str)
        or not _import_sibling("keelpin_native_locks").is_safe_node_install_path(obj["install_path"])
    ):
        errors.append(f"{prefix}.install_path is not a safe Node install path")
    if require_env and (not isinstance(obj["environment"], str) or obj["environment"] not in env_ids):
        errors.append(f"{prefix}.environment unknown: {obj['environment']!r}")
    if not isinstance(obj["name"], str) or not (NPM_NAME_RE if node else DEP_NAME_RE).fullmatch(obj["name"]):
        errors.append(f"{prefix}.name invalid: {obj['name']!r}")
    if not isinstance(obj["version"], str) or not (NPM_VERSION_RE if node else VERSION_RE).fullmatch(obj["version"]):
        errors.append(f"{prefix}.version invalid: {obj['version']!r}")
    if not isinstance(obj["filename"], str) or not (TARBALL_RE if node else WHEEL_RE).fullmatch(obj["filename"]):
        errors.append(f"{prefix}.filename must be a basename {'.tgz' if node else '.whl'} file: {obj['filename']!r}")
    if not isinstance(obj["sha256"], str) or not SHA256_RE.fullmatch(obj["sha256"]):
        errors.append(f"{prefix}.sha256 invalid digest: {obj['sha256']!r}")


def _artifact_location(item: dict[str, Any], node: bool) -> str:
    name = item["name"]
    if node:
        path = item.get("install_path")
        return path if isinstance(path, str) else f"node_modules/{name}"
    return normalize_pep503(name)


def validate_lock_data(lock: Any) -> list[str]:
    """Validate keelpin.lock/1 structure and cross-field invariants."""
    errors: list[str] = []
    if not isinstance(lock, dict):
        return ["lock root must be a JSON object"]

    expected_top = {
        "schema",
        "ecosystem",
        "package_manager",
        "dependency",
        "environments",
        "pinned_versions",
        "properties",
        "workarounds",
    }
    missing = sorted(expected_top - set(lock.keys()))
    extra = sorted(set(lock.keys()) - expected_top)
    if missing:
        errors.append(f"lock missing required fields: {', '.join(missing)}")
    if extra:
        errors.append(f"lock contains unknown fields: {', '.join(extra)}")

    if lock.get("schema") != LOCK_SCHEMA:
        errors.append(f"unsupported schema version: {lock.get('schema')!r} (expected {LOCK_SCHEMA!r})")
    ecosystem = lock.get("ecosystem")
    node = ecosystem == "node"
    manager = "npm" if node else "pip"
    runtime_requires = "node_requires" if node else "python_requires"
    name_re = NPM_NAME_RE if node else DEP_NAME_RE
    version_re = NPM_VERSION_RE if node else VERSION_RE
    artifact_re = TARBALL_RE if node else WHEEL_RE
    extension = ".tgz" if node else ".whl"
    if ecosystem not in ("python", "node"):
        errors.append(f"unsupported ecosystem: {ecosystem!r} (expected 'python' or 'node')")
    if lock.get("package_manager") != manager:
        errors.append(f"unsupported package_manager: {lock.get('package_manager')!r} (expected {manager!r})")

    dep = lock.get("dependency")
    target_norm_dep: str | None = None
    if not isinstance(dep, dict):
        errors.append("dependency must be an object")
    else:
        if set(dep.keys()) != {"name", "manifest"}:
            errors.append("dependency must contain exactly 'name' and 'manifest'")
        if not isinstance(dep.get("name"), str) or not name_re.fullmatch(dep["name"]):
            errors.append(f"invalid dependency.name: {dep.get('name')!r}")
        else:
            target_norm_dep = _artifact_location(dep, node)
        if not is_safe_relative_path(dep.get("manifest", "")):
            errors.append(f"invalid dependency.manifest relative path: {dep.get('manifest')!r}")
        elif node and Path(dep["manifest"]).name != "package.json":
            errors.append("dependency.manifest must identify package.json for node/npm")

    env_ids: set[str] = set()
    base_node_paths: dict[str, set[str]] = {}
    envs = lock.get("environments")
    if not isinstance(envs, list) or not envs:
        errors.append("environments must be a non-empty array")
    else:
        for idx, env in enumerate(envs):
            prefix = f"environments[{idx}]"
            if not isinstance(env, dict):
                errors.append(f"{prefix} must be an object")
                continue
            req = {"id", runtime_requires, "platform"}
            allowed = req | {"env_vars", "base_artifacts"} | (set() if node else {"base_requirements"})
            if not req.issubset(env.keys()) or not set(env.keys()).issubset(allowed):
                errors.append(f"{prefix} has missing or unknown keys")
                continue
            eid = env["id"]
            if not isinstance(eid, str) or not ID_RE.fullmatch(eid):
                errors.append(f"{prefix}.id invalid: {eid!r}")
            elif eid in env_ids:
                errors.append(f"duplicate environment id: {eid!r}")
            else:
                env_ids.add(eid)
            try:
                (parse_node_requires_clauses if node else parse_python_requires_clauses)(env[runtime_requires])
            except ValueError as exc:
                errors.append(f"{prefix}.{runtime_requires} invalid: {exc}")
            if env["platform"] not in ("any", "linux", "darwin", "win32"):
                errors.append(f"{prefix}.platform invalid: {env['platform']!r}")
            if "env_vars" in env:
                ev = env["env_vars"]
                if not isinstance(ev, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in ev.items()
                ):
                    errors.append(f"{prefix}.env_vars must map string to string")
                else:
                    for k in ev:
                        if any(tok in k.upper() for tok in SENSITIVE_ENV_SUBSTRINGS):
                            errors.append(f"{prefix}.env_vars forbids credential-like key {k!r}")
            if "base_requirements" in env:
                br = env["base_requirements"]
                if not isinstance(br, dict) or set(br.keys()) != {"path", "sha256"}:
                    errors.append(f"{prefix}.base_requirements must contain exactly 'path' and 'sha256'")
                else:
                    if not is_safe_relative_path(br["path"]):
                        errors.append(f"{prefix}.base_requirements.path invalid relative path: {br['path']!r}")
                    if not isinstance(br["sha256"], str) or not SHA256_RE.fullmatch(br["sha256"]):
                        errors.append(f"{prefix}.base_requirements.sha256 invalid digest: {br['sha256']!r}")
            if "base_artifacts" in env:
                ba = env["base_artifacts"]
                if not isinstance(ba, list):
                    errors.append(f"{prefix}.base_artifacts must be an array")
                else:
                    seen_ba: set[str] = set()
                    for bidx, item in enumerate(ba):
                        bp = f"{prefix}.base_artifacts[{bidx}]"
                        _validate_named_artifact(item, bp, errors, require_env=False, env_ids=env_ids, node=node)
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            norm_n = _artifact_location(item, node)
                            if target_norm_dep and norm_n == target_norm_dep:
                                errors.append(f"{bp}: base_artifacts cannot pin target dependency {item['name']!r}")
                            if norm_n in seen_ba:
                                errors.append(f"{bp}: duplicate package {item['name']!r} in base_artifacts")
                            seen_ba.add(norm_n)
                    if node and isinstance(eid, str):
                        base_node_paths[eid] = seen_ba

    pinned_versions: set[str] = set()
    pvs = lock.get("pinned_versions")
    if not isinstance(pvs, list) or not pvs:
        errors.append("pinned_versions must be a non-empty array")
    else:
        for idx, pv in enumerate(pvs):
            prefix = f"pinned_versions[{idx}]"
            allowed_pv = {"version", "artifacts", "dependencies"}
            if not isinstance(pv, dict) or not {"version", "artifacts"}.issubset(pv.keys()) or not set(pv.keys()).issubset(allowed_pv):
                errors.append(f"{prefix} must contain 'version', 'artifacts' (and optional 'dependencies')")
                continue
            ver = pv["version"]
            if not isinstance(ver, str) or not version_re.fullmatch(ver):
                errors.append(f"{prefix}.version invalid: {ver!r}")
            elif ver in pinned_versions:
                errors.append(f"duplicate pinned version: {ver!r}")
            else:
                pinned_versions.add(ver)
            arts = pv["artifacts"]
            if not isinstance(arts, list) or not arts:
                errors.append(f"{prefix}.artifacts must be a non-empty array")
                continue
            seen_art_envs: set[str] = set()
            for aidx, art in enumerate(arts):
                ap = f"{prefix}.artifacts[{aidx}]"
                if not isinstance(art, dict) or set(art.keys()) != {"environment", "filename", "sha256"}:
                    errors.append(f"{ap} must contain exactly 'environment', 'filename', 'sha256'")
                    continue
                if not isinstance(art["environment"], str) or art["environment"] not in env_ids:
                    errors.append(f"{ap}.environment unknown: {art['environment']!r}")
                elif art["environment"] in seen_art_envs:
                    errors.append(f"{ap}: duplicate artifact for environment {art['environment']!r}")
                else:
                    seen_art_envs.add(art["environment"])
                if not isinstance(art["filename"], str) or not artifact_re.fullmatch(art["filename"]):
                    errors.append(f"{ap}.filename must be a basename {extension} file: {art['filename']!r}")
                if not isinstance(art["sha256"], str) or not SHA256_RE.fullmatch(art["sha256"]):
                    errors.append(f"{ap}.sha256 invalid digest: {art['sha256']!r}")
            if "dependencies" in pv:
                deps_list = pv["dependencies"]
                if not isinstance(deps_list, list):
                    errors.append(f"{prefix}.dependencies must be an array")
                else:
                    seen_dep_keys: set[tuple[str, str]] = set()
                    for didx, ditem in enumerate(deps_list):
                        dp = f"{prefix}.dependencies[{didx}]"
                        _validate_named_artifact(ditem, dp, errors, require_env=True, env_ids=env_ids, node=node)
                        if isinstance(ditem, dict) and isinstance(ditem.get("name"), str) and isinstance(ditem.get("environment"), str):
                            norm_n = _artifact_location(ditem, node)
                            if target_norm_dep and norm_n == target_norm_dep:
                                errors.append(f"{dp}: transitive dependencies cannot duplicate target dependency")
                            dk = (ditem["environment"], norm_n)
                            if dk in seen_dep_keys:
                                errors.append(f"{dp}: duplicate transitive dependency {ditem['name']!r} in {ditem['environment']!r}")
                            if node and norm_n in base_node_paths.get(ditem["environment"], set()):
                                errors.append(f"{dp}: duplicate install path across base and transitive artifacts: {norm_n}")
                            seen_dep_keys.add(dk)

    prop_ids: set[str] = set()
    props = lock.get("properties")
    if not isinstance(props, list) or not props:
        errors.append("properties must be a non-empty array")
    else:
        for idx, prop in enumerate(props):
            prefix = f"properties[{idx}]"
            req_p = {"id", "description", "observable", "comparison", "fixture", "environments", "inputs"}
            if not isinstance(prop, dict) or set(prop.keys()) != req_p:
                errors.append(f"{prefix} must contain exact required fields")
                continue
            pid = prop["id"]
            if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
                errors.append(f"{prefix}.id invalid: {pid!r}")
            elif pid in prop_ids:
                errors.append(f"duplicate property id: {pid!r}")
            else:
                prop_ids.add(pid)
            for str_f in ("description", "observable"):
                if not isinstance(prop[str_f], str) or not prop[str_f].strip():
                    errors.append(f"{prefix}.{str_f} must be a non-empty string")
            comp = prop["comparison"]
            if not isinstance(comp, dict) or "mode" not in comp:
                errors.append(f"{prefix}.comparison must be an object with 'mode'")
            else:
                mode = comp["mode"]
                if mode == "exact_match":
                    if set(comp.keys()) != {"mode", "expected"}:
                        errors.append(f"{prefix}.comparison for 'exact_match' must contain only 'mode' and 'expected'")
                elif mode == "predicate":
                    if not set(comp.keys()).issubset({"mode", "allow_observation_drift"}):
                        errors.append(f"{prefix}.comparison for 'predicate' allows only 'mode' and optional 'allow_observation_drift'")
                    if "allow_observation_drift" in comp and not isinstance(comp["allow_observation_drift"], bool):
                        errors.append(f"{prefix}.comparison.allow_observation_drift must be boolean")
                elif mode == "equal_observation":
                    if set(comp.keys()) != {"mode"}:
                        errors.append(f"{prefix}.comparison for 'equal_observation' must contain only 'mode'")
                else:
                    errors.append(f"{prefix}.comparison.mode invalid: {mode!r}")

            fix = prop["fixture"]
            if not isinstance(fix, dict):
                errors.append(f"{prefix}.fixture must be an object")
            else:
                req_f = {"path", "sha256", "entrypoint"}
                allowed_f = req_f | {"timeout_seconds"}
                if not req_f.issubset(fix.keys()) or not set(fix.keys()).issubset(allowed_f):
                    errors.append(f"{prefix}.fixture has missing or unknown keys")
                else:
                    if not is_safe_relative_path(fix["path"]):
                        errors.append(f"{prefix}.fixture.path invalid relative path: {fix['path']!r}")
                    elif node and Path(fix["path"]).suffix != ".mjs":
                        errors.append(f"{prefix}.fixture.path must identify an .mjs fixture for node/npm")
                    if not isinstance(fix["sha256"], str) or not SHA256_RE.fullmatch(fix["sha256"]):
                        errors.append(f"{prefix}.fixture.sha256 invalid: {fix['sha256']!r}")
                    if not isinstance(fix["entrypoint"], str) or not ENTRYPOINT_RE.fullmatch(fix["entrypoint"]):
                        errors.append(f"{prefix}.fixture.entrypoint invalid: {fix['entrypoint']!r}")
                    if "timeout_seconds" in fix:
                        ts = fix["timeout_seconds"]
                        if isinstance(ts, bool) or not isinstance(ts, int) or not (1 <= ts <= 300):
                            errors.append(f"{prefix}.fixture.timeout_seconds must be integer in [1, 300]")

            penvs = prop["environments"]
            if not isinstance(penvs, list) or not penvs:
                errors.append(f"{prefix}.environments must be a non-empty array")
            else:
                if len(set(penvs)) != len(penvs):
                    errors.append(f"{prefix}.environments contains duplicate entries")
                for pe in penvs:
                    if pe not in env_ids:
                        errors.append(f"{prefix}.environments references unknown environment {pe!r}")

            if not isinstance(prop["inputs"], dict):
                errors.append(f"{prefix}.inputs must be an object")

    workarounds = lock.get("workarounds")
    if not isinstance(workarounds, list):
        errors.append("workarounds must be an array")
    else:
        seen_w: set[str] = set()
        for idx, wa in enumerate(workarounds):
            prefix = f"workarounds[{idx}]"
            if not isinstance(wa, dict) or set(wa.keys()) != {
                "id",
                "code_ref",
                "protected_properties",
                "selectors",
            }:
                errors.append(f"{prefix} has missing or unknown keys")
                continue
            wid = wa["id"]
            if not isinstance(wid, str) or not ID_RE.fullmatch(wid):
                errors.append(f"{prefix}.id invalid: {wid!r}")
            elif wid in seen_w:
                errors.append(f"duplicate workaround id: {wid!r}")
            else:
                seen_w.add(wid)
            if not isinstance(wa["code_ref"], str) or not wa["code_ref"].strip():
                errors.append(f"{prefix}.code_ref must be a non-empty string")
            pps = wa["protected_properties"]
            if not isinstance(pps, list) or not pps:
                errors.append(f"{prefix}.protected_properties must be a non-empty array")
            else:
                for pp in pps:
                    if pp not in prop_ids:
                        errors.append(f"{prefix}.protected_properties references unknown property {pp!r}")
            sels = wa["selectors"]
            if not isinstance(sels, dict) or "kind" not in sels:
                errors.append(f"{prefix}.selectors must be an object with 'kind' ('env_vars', 'entrypoints', or 'patch')")
                continue
            skind = sels["kind"]
            if skind == "env_vars":
                if set(sels.keys()) != {"kind", "with_workaround", "without_workaround"}:
                    errors.append(f"{prefix}.selectors (env_vars) must have 'kind', 'with_workaround', 'without_workaround'")
                else:
                    for sk in ("with_workaround", "without_workaround"):
                        sv = sels[sk]
                        if not isinstance(sv, dict) or not all(
                            isinstance(k, str) and isinstance(v, str) for k, v in sv.items()
                        ):
                            errors.append(f"{prefix}.selectors.{sk} must map string to string")
            elif skind == "entrypoints":
                if set(sels.keys()) != {"kind", "with_entrypoint", "without_entrypoint"}:
                    errors.append(f"{prefix}.selectors (entrypoints) must have 'kind', 'with_entrypoint', 'without_entrypoint'")
                else:
                    for sk in ("with_entrypoint", "without_entrypoint"):
                        if not isinstance(sels[sk], str) or not ENTRYPOINT_RE.fullmatch(sels[sk]):
                            errors.append(f"{prefix}.selectors.{sk} invalid entrypoint: {sels[sk]!r}")
            elif skind == "patch":
                if set(sels.keys()) != {"kind", "without_patch_path", "without_patch_sha256"}:
                    errors.append(f"{prefix}.selectors (patch) must have 'kind', 'without_patch_path', 'without_patch_sha256'")
                else:
                    if not is_safe_relative_path(sels["without_patch_path"]):
                        errors.append(f"{prefix}.selectors.without_patch_path invalid relative path")
                    if not isinstance(sels["without_patch_sha256"], str) or not SHA256_RE.fullmatch(sels["without_patch_sha256"]):
                        errors.append(f"{prefix}.selectors.without_patch_sha256 invalid digest")
            else:
                errors.append(f"{prefix}.selectors.kind invalid: {skind!r}")

    return errors


def parse_lock_bytes(raw: bytes, source_desc: str = "lockfile") -> tuple[dict[str, Any], str]:
    digest = sha256_bytes(raw)
    try:
        data = load_strict_json(raw.decode("utf-8"))
    except Exception as exc:
        raise KeelpinError(f"failed to parse {source_desc} JSON: {exc}") from exc
    errs = validate_lock_data(data)
    if errs:
        raise KeelpinError(f"invalid {source_desc}:\n- " + "\n- ".join(errs))
    return data, digest


def load_lock_file(lock_path: Path) -> tuple[dict[str, Any], str]:
    if not lock_path.is_file():
        raise KeelpinError(f"lockfile not found: {lock_path}")
    return parse_lock_bytes(lock_path.read_bytes(), str(lock_path))


def compute_directory_tree_sha256(root: Path, *, node: bool = False) -> str:
    """Deterministic SHA-256 over a consumer directory tree (read-only)."""
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".venv", ".mypy_cache", ".ruff_cache"}
    if node:
        skip_dirs.add("node_modules")
    h = hashlib.sha256()
    entries: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".pyo")):
                continue
            entries.append(Path(dirpath) / fn)
    for file_path in sorted(entries):
        rel = file_path.relative_to(root).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        if file_path.is_symlink():
            h.update(b"L")
            h.update(os.readlink(file_path).encode("utf-8"))
        else:
            h.update(b"F")
            h.update(file_path.read_bytes())
        h.update(b"\x00")
    return "sha256:" + h.hexdigest()


def run_git(repo: Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        [
            "git",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "core.autocrlf=false",
            "-C",
            str(repo),
            *args,
        ],
        capture_output=True,
        text=text,
        env=os.environ | {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"},
        timeout=30,
    )


def resolve_git_commit(repo: Path, ref: str) -> str:
    res = run_git(repo, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"])
    if res.returncode != 0:
        raise KeelpinError(f"unable to resolve Git commit {ref!r} in {repo}: {res.stderr.strip()}")
    return res.stdout.strip()


def export_git_commit(repo: Path, sha: str, dest: Path) -> None:
    res = run_git(repo, ["archive", "--format=tar", sha], text=False)
    if res.returncode != 0:
        raise KeelpinError(f"git archive failed for {sha}: {res.stderr.decode('utf-8', 'replace').strip()}")
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".tar") as tf:
        tf.write(res.stdout)
        tf.flush()
        with tarfile.open(tf.name, "r") as tar:
            tar.extractall(path=dest, filter="data")


def parse_exact_dependency_version(pyproject_path: Path, dep_name: str) -> str | None:
    """Extract exact ==<version> pin for dep_name from pyproject.toml."""
    if not pyproject_path.is_file():
        return None
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    target = normalize_pep503(dep_name)
    project = data.get("project", {})
    candidates: list[str] = []
    if isinstance(project.get("dependencies"), list):
        candidates.extend(x for x in project["dependencies"] if isinstance(x, str))
    opt = project.get("optional-dependencies", {})
    if isinstance(opt, dict):
        for vals in opt.values():
            if isinstance(vals, list):
                candidates.extend(x for x in vals if isinstance(x, str))

    for req in candidates:
        base_req = req.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)\s*$", base_req)
        if m and normalize_pep503(m.group(1)) == target:
            return m.group(2)
    return None


def _read_package_json(path: Path) -> dict[str, Any]:
    try:
        data = load_strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeelpinError) as exc:
        raise KeelpinError(f"invalid package.json: {exc}") from exc
    if not isinstance(data, dict):
        raise KeelpinError("package.json must contain a JSON object")
    return data


def _node_dependency_sections(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    sections = {section: manifest[section] for section in NPM_DEPENDENCY_SECTIONS if section in manifest}
    if any(not isinstance(entries, dict) for entries in sections.values()):
        raise KeelpinError("package.json dependency sections must be JSON objects")
    return sections


def parse_exact_node_dependency_version(package_json_path: Path, dep_name: str) -> str | None:
    if not package_json_path.is_file():
        return None
    sections = _node_dependency_sections(_read_package_json(package_json_path))
    pins = [entries[dep_name] for entries in sections.values() if dep_name in entries]
    if all(isinstance(pin, str) and NPM_VERSION_RE.fullmatch(pin) for pin in pins) and len(set(pins)) == 1:
        return pins[0]
    return None


def check_package_json_target_only_change(base_path: Path, cand_path: Path, dep_name: str) -> list[str]:
    def normalized(path: Path) -> dict[str, Any]:
        data = _read_package_json(path)
        for entries in _node_dependency_sections(data).values():
            if dep_name in entries and isinstance(entries[dep_name], str) and NPM_VERSION_RE.fullmatch(entries[dep_name]):
                entries[dep_name] = None
        return data

    if not base_path.is_file() or not cand_path.is_file():
        return [f"{base_path.name}:manifest_added_or_removed"]
    base, candidate = normalized(base_path), normalized(cand_path)
    return [
        f"{base_path.name}:{key}" for key in sorted(base.keys() | candidate.keys())
        if key not in base or key not in candidate or canonical_json(base[key]) != canonical_json(candidate[key])
    ]


def _inspect_runtime(args: argparse.Namespace, node: bool) -> dict[str, Any]:
    if (inspected := getattr(args, "_runtime_info", None)) is not None:
        return inspected
    try:
        if node:
            return runtime.inspect_node_runtime(args.node)
        info = runtime.inspect_python_runtime(args.python)
        if info["version_tuple"] < (3, 11):
            raise ValueError("Python 3.11 or newer is required")
        return info
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise KeelpinError(f"cannot inspect selected --{'node' if node else 'python'} runtime: {exc}") from exc


def _wheel_abi_error(filename: str, info: dict[str, Any]) -> str | None:
    try:
        return runtime.check_wheel_abi_compatibility(filename, info)[1]
    except ValueError as exc:
        return f"wheel {filename!r} has invalid ABI/platform tags: {exc}; supply a valid wheel for --python"


def _verified_wheel_abi_error(records: Iterable[dict[str, Any]], info: dict[str, Any]) -> str | None:
    errors = [_wheel_abi_error(record["filename"], info) for record in records if record["verified"]]
    return next((error for error in errors if error is not None), None)


def _sandbox_probe(mode: str) -> dict[str, Any]:
    if mode != "local":
        runtime.require_edition(f"--sandbox {mode}", "enterprise")
    probe = runtime.probe_bwrap() if mode != "local" else {"available": False}
    if mode == "bwrap" and not probe["available"]:
        raise KeelpinError(f"bwrap sandbox unavailable: {probe['reason']}")
    return probe


def _fixture_command(
    cmd: list[str], scratch: Path, cwd: Path, sandbox: dict[str, Any] | None, vpy: Path | None = None,
) -> list[str]:
    if not sandbox or not sandbox["available"]:
        return cmd
    readonly = [vpy.parent.parent] if vpy is not None and not vpy.is_relative_to(scratch) else []
    try:
        return runtime.wrap_with_sandbox(
            cmd, sandbox_mode="bwrap", rw_dirs=[scratch], ro_dirs=readonly, cwd=cwd, probe=sandbox,
        )[0]
    except (OSError, ValueError, runtime.RuntimeSandboxError) as exc:
        raise KeelpinError(f"cannot configure bwrap sandbox: {exc}") from exc


def find_artifact_path(find_links: list[Path], filename: str) -> Path | None:
    for root in find_links:
        candidate = root / filename
        if candidate.is_file():
            return candidate
    return None


_BASE_ENV_KEYS = frozenset({
    "PATH", "LANG", "LC_ALL", "TZ", "PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE",
    "PYTHONUTF8", "HOME", "TMPDIR", "NO_PROXY", "PIP_NO_INDEX", "PIP_DISABLE_PIP_VERSION_CHECK",
})
_NODE_BLOCKED_PREFIXES = ("NODE_", "NPM_", "LD_", "DYLD_", "HTTP_", "HTTPS_")
_NODE_BLOCKED_KEYS = frozenset({"ALL_PROXY", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME"})


def _normalize_extra_env(extra_env: dict[str, str] | None, *, node: bool = False) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (extra_env or {}).items():
        upper = k.upper()
        if any(tok in upper for tok in SENSITIVE_ENV_SUBSTRINGS):
            continue
        if node and (upper in _BASE_ENV_KEYS or upper.startswith(_NODE_BLOCKED_PREFIXES) or upper in _NODE_BLOCKED_KEYS):
            continue
        out[k] = v
    return out


def _selector_env_allowed(key: str, *, node: bool) -> bool:
    upper = key.upper()
    return (upper not in _BASE_ENV_KEYS and upper not in _NODE_BLOCKED_KEYS
            and not upper.startswith((*_NODE_BLOCKED_PREFIXES, "PYTHON", "PIP_"))
            and bool(_normalize_extra_env({key: ""}, node=node)))


def build_scrubbed_env(scratch_root: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    home_dir = scratch_root / "empty_home"
    tmp_dir = scratch_root / "tmp"
    home_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUTF8": "1",
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "NO_PROXY": "*",
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    env.update(_normalize_extra_env(extra_env, node=False))
    return env


def build_node_env(scratch_root: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = build_scrubbed_env(scratch_root)
    env.update(_normalize_extra_env(extra_env, node=True))
    return env


def venv_python_path(venv_dir: Path) -> Path:
    unix_py = venv_dir / "bin" / "python"
    if unix_py.exists():
        return unix_py
    win_py = venv_dir / "Scripts" / "python.exe"
    if win_py.exists():
        return win_py
    raise KeelpinError(f"unable to locate python binary in venv {venv_dir}")


def _normalize_req_for_target(req: str, target_norm: str) -> str:
    base_part, sep, marker = req.partition(";")
    m = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)\s*$",
        base_part.strip(),
    )
    if m and normalize_pep503(m.group(1)) == target_norm:
        extras = m.group(2) or ""
        tail = f"; {marker.strip()}" if sep else ""
        return f"{target_norm}{extras}==<KEELPIN_TARGET_PIN>{tail}"
    return req


def check_pyproject_target_only_change(base_path: Path, cand_path: Path, dep_name: str) -> list[str]:
    """Return non-target change descriptors if pyproject.toml changed beyond dep_name's exact ==pin."""
    if not base_path.is_file() or not cand_path.is_file():
        return [f"{base_path.name}:missing_on_one_side"]
    try:
        base_data = tomllib.loads(base_path.read_text(encoding="utf-8"))
        cand_data = tomllib.loads(cand_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{base_path.name}:toml_parse_error:{exc}"]

    target_norm = normalize_pep503(dep_name)

    def _strip_target(doc: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(doc)
        proj = out.get("project")
        if isinstance(proj, dict):
            if isinstance(proj.get("dependencies"), list):
                proj["dependencies"] = [
                    _normalize_req_for_target(x, target_norm) if isinstance(x, str) else x
                    for x in proj["dependencies"]
                ]
            opt = proj.get("optional-dependencies")
            if isinstance(opt, dict):
                for grp, vals in opt.items():
                    if isinstance(vals, list):
                        opt[grp] = [
                            _normalize_req_for_target(x, target_norm) if isinstance(x, str) else x
                            for x in vals
                        ]
        return out

    norm_base = _strip_target(base_data)
    norm_cand = _strip_target(cand_data)
    if norm_base == norm_cand:
        return []

    diffs: list[str] = []
    all_top = sorted(set(norm_base.keys()) | set(norm_cand.keys()))
    for key in all_top:
        if norm_base.get(key) != norm_cand.get(key):
            diffs.append(f"{base_path.name}:non_target_change:{key}")
    return diffs or [f"{base_path.name}:non_target_change"]


def parse_and_validate_base_requirements(req_path: Path, target_dep_name: str) -> tuple[bool, list[str], str | None]:
    """Parse a pinned pip requirements file, rejecting network directives or target collisions."""
    raw_lines = req_path.read_text(encoding="utf-8").splitlines()
    joined_lines: list[str] = []
    buf = ""
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                joined_lines.append(buf.strip())
                buf = ""
            continue
        if stripped.endswith("\\"):
            buf += " " + stripped[:-1].strip()
        else:
            joined_lines.append((buf + " " + stripped).strip())
            buf = ""
    if buf:
        joined_lines.append(buf.strip())

    target_norm = normalize_pep503(target_dep_name)
    forbidden_prefixes = ("-e", "--editable", "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-r", "--requirement", "-c", "--constraint", "http://", "https://", "git+")
    validated: list[str] = []
    for line in joined_lines:
        low = line.lower()
        if any(low.startswith(p) for p in forbidden_prefixes) or "http://" in low or "https://" in low:
            return False, [], f"forbidden directive or URL in base_requirements: {line[:80]}"
        if "--hash=sha256:" not in line:
            return False, [], f"base_requirements entry missing --hash=sha256: {line[:80]}"
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)", line)
        if not m:
            return False, [], f"base_requirements entry must be exact pkg==version pin: {line[:80]}"
        if normalize_pep503(m.group(1)) == target_norm:
            return False, [], f"base_requirements collides with target dependency {target_dep_name!r}"
        validated.append(line)
    return True, validated, None


def prepare_isolated_venv(
    *,
    venv_dir: Path,
    scratch_root: Path,
    pinned_wheels: list[tuple[str, str, str]],
    find_links: list[Path],
    base_req_lines: list[str] | None = None,
    timeout_seconds: int = 90,
    cache_dir: Path | None = None,
    cache_key: str | None = None,
    python_exe: str = sys.executable,
) -> tuple[bool, Path | None, str | None, bool]:
    """Create (or reuse from opt-in cache) isolated venv installing hash-verified wheels via pip --no-index.

    pinned_wheels: list of (pkg_name, version, 'sha256:<hex>').
    Returns (ok, vpy_path, error_detail, cache_hit).
    """
    if cache_dir is not None and cache_key is not None:
        cached_venv = cache_dir / f"venv_{cache_key}"
        sentinel = cached_venv / ".keelpin-ready.json"
        if sentinel.is_file():
            try:
                meta = load_strict_json(sentinel.read_text(encoding="utf-8"))
                vpy = venv_python_path(cached_venv)
                if meta.get("cache_key") == cache_key and vpy.exists():
                    return True, vpy, None, True
            except Exception:
                pass

    target_dir = venv_dir
    if cache_dir is not None and cache_key is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        target_dir = Path(tempfile.mkdtemp(prefix=f"staging_{cache_key[:12]}_", dir=cache_dir))

    scrubbed = build_scrubbed_env(scratch_root)
    try:
        res_venv = subprocess.run(
            [python_exe, "-I", "-m", "venv", "--without-pip", str(target_dir)],
            capture_output=True,
            text=True,
            env=scrubbed,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        if cache_dir is not None and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        return False, None, "venv creation timed out", False
    if res_venv.returncode != 0:
        if cache_dir is not None and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        return False, None, sanitize_message(res_venv.stderr or res_venv.stdout, [scratch_root]), False

    vpy = venv_python_path(target_dir)
    req_lines = [
        f"{pkg}=={ver} --hash=sha256:{sha.split(':', 1)[1]}"
        for pkg, ver, sha in pinned_wheels
    ]
    if base_req_lines:
        req_lines.extend(base_req_lines)
    req_file = scratch_root / f"req_{venv_dir.name}_{os.getpid()}_{hashlib.sha256(str(target_dir).encode()).hexdigest()[:8]}.txt"
    req_file.write_text("\n".join(req_lines) + "\n", encoding="utf-8")

    find_links_args: list[str] = []
    for fl in find_links:
        find_links_args.extend(["--find-links", str(fl)])

    try:
        res_pip = subprocess.run(
            [
                python_exe,
                "-I",
                "-m",
                "pip",
                "--python",
                str(vpy),
                "install",
                "--no-index",
                *find_links_args,
                "--no-deps",
                "--require-hashes",
                "--no-compile",
                "--no-cache-dir",
                "--disable-pip-version-check",
                "--quiet",
                "-r",
                str(req_file),
            ],
            capture_output=True,
            text=True,
            env=scrubbed,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        if cache_dir is not None and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        return False, None, "pip install timed out", False
    if res_pip.returncode != 0:
        if cache_dir is not None and target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        return False, None, sanitize_message(res_pip.stderr or res_pip.stdout, [scratch_root]), False

    if cache_dir is not None and cache_key is not None:
        cached_venv = cache_dir / f"venv_{cache_key}"
        sentinel = target_dir / ".keelpin-ready.json"
        sentinel.write_text(json.dumps({"cache_key": cache_key}, sort_keys=True) + "\n", encoding="utf-8")
        try:
            target_dir.rename(cached_venv)
        except OSError:
            # Another concurrent worker populated the exact same cache key first.
            shutil.rmtree(target_dir, ignore_errors=True)
        vpy = venv_python_path(cached_venv)
        return True, vpy, None, False

    return True, vpy, None, False


def _read_node_tarball_manifest(path: Path) -> dict[str, Any]:
    with tarfile.open(path, "r:gz") as archive:
        manifest = archive.getmember("package/package.json")
        if not manifest.isfile() or manifest.size > 4 * 1024 * 1024:
            raise KeelpinError("invalid package/package.json in tarball")
        with archive.extractfile(manifest) as handle:
            result = load_strict_json(handle.read().decode("utf-8"))
    if not isinstance(result, dict):
        raise KeelpinError("package/package.json must contain a JSON object")
    return result


def prepare_isolated_node_env(
    *,
    env_dir: Path,
    artifacts: list[tuple[str, str, str, str, str]],
    find_links: list[Path],
    runtime_info: dict[str, Any],
    cache_dir: Path | None,
) -> tuple[bool, Path | None, str | None, bool]:
    """Extract verified local tarballs without invoking npm or lifecycle scripts."""
    scratch = env_dir.parent
    planned = {(location or f"node_modules/{name}"): (name, version)
               for name, version, _, _, location in artifacts}
    if len(planned) != len(artifacts):
        return False, None, "duplicate npm install path", False

    def installed_exactly(root: Path) -> bool:
        try:
            return all(
                not (root / path).is_symlink()
                and (data := _read_package_json(root / path / "package.json")).get("name") == name
                and data.get("version") == version
                for path, (name, version) in planned.items()
            )
        except (OSError, ValueError, KeelpinError):
            return False

    cached = None
    if cache_dir is not None:
        payload = ["verified-node-tree/1", runtime_info, sorted(artifacts)]
        key = sha256_bytes(canonical_json(payload).encode()).split(":")[1]
        cached = cache_dir / f"npm_{key}"
        if (cached / ".keelpin-ready").is_file() and installed_exactly(cached):
            return True, cached, None, True

    try:
        entries = []
        for name, version, filename, digest, location in artifacts:
            source = find_artifact_path(find_links, filename)
            if source is None:
                raise KeelpinError(f"npm artifact disappeared: {filename}")
            entries.append({"name": name, "install_path": location or None,
                            "tarball_path": source, "expected_sha256": digest})
        _import_sibling("keelpin_native_locks").extract_verified_node_tree(env_dir, entries)
        if not installed_exactly(env_dir):
            return False, None, "npm tarball identity mismatch with the declared package tree", False

        for location in planned:
            data = _read_package_json(env_dir / location / "package.json")
            for section in ("dependencies", "optionalDependencies", "peerDependencies"):
                refs = data.get(section, {})
                if not isinstance(refs, dict) or any(
                    not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9.*~^=<> +|\t-]+", ref)
                    for ref in refs.values()
                ):
                    raise KeelpinError(f"npm tarball contains a dependency source other than a registry version/range: {location}")
                for dependency, spec in refs.items():
                    if section == "optionalDependencies" or dependency in data.get("optionalDependencies", {}):
                        continue
                    if section == "peerDependencies" and data.get("peerDependenciesMeta", {}).get(dependency, {}).get("optional") is True:
                        continue
                    parts = location.split("/")
                    roots = ["/".join(parts[:index]) for index, part in enumerate(parts)
                             if part == "node_modules"]
                    if section != "peerDependencies":
                        roots.append(location)
                    installed = next(
                        (planned[path][1] for root in reversed(roots)
                         if (path := f"{root + '/' if root else ''}node_modules/{dependency}") in planned),
                        None,
                    )
                    if installed is None or (NPM_VERSION_RE.fullmatch(spec) and installed != spec):
                        raise KeelpinError(f"{location}: npm dependency {dependency}@{spec} not satisfied by declared artifacts")
        if cached is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (env_dir / ".keelpin-ready").touch()
            try:
                env_dir.rename(cached)
                return True, cached, None, False
            except OSError:
                if (cached / ".keelpin-ready").is_file() and installed_exactly(cached):
                    return True, cached, None, True
        return True, env_dir, None, False
    except (OSError, ValueError, KeyError, TypeError, AttributeError, KeelpinError) as exc:
        return False, None, sanitize_message(str(exc), [scratch]), False


def run_node_fixture_once(
    *,
    vpy: Path,
    runner_script: Path,
    consumer_root: Path,
    fixture_abs: Path,
    entrypoint: str,
    inputs: dict[str, Any],
    env_vars: dict[str, str],
    scratch_root: Path,
    timeout_seconds: int,
    node_exe: str = "node",
    sandbox: dict[str, Any] | None = None,
    prepared_stage: Path | None = None,
    coverage_reader: Any = None,
) -> dict[str, Any]:
    """Run a trusted ESM fixture from a private stage with separately installed npm packages."""
    with tempfile.TemporaryDirectory(prefix="node_run_", dir=scratch_root) as directory:
        run_dir = Path(directory)
        stage = prepared_stage or run_dir / "consumer"
        try:
            fixture_rel = fixture_abs.resolve().relative_to(consumer_root.resolve())
            modules = vpy / "node_modules"
            if prepared_stage is None:
                shutil.copytree(consumer_root, stage, symlinks=True, ignore=shutil.ignore_patterns("node_modules"))
                shutil.copytree(modules, stage / "node_modules", symlinks=True)
            dedicated = prepared_stage is not None and sandbox and sandbox["available"]
            visible = runtime.SANDBOX_WORK_ROOT / "consumer" if dedicated else stage
            cfg = run_dir / "cfg.json"
            cfg.write_text(canonical_json({"fixture_abs": str(visible / fixture_rel),
                                          "entrypoint": entrypoint, "inputs": inputs}), encoding="utf-8")
            env = build_node_env(run_dir, env_vars)
            env["NODE_PATH"] = str(visible / "node_modules" if prepared_stage is not None else modules)
            if coverage_reader is not None:
                coverage_dir = run_dir / "coverage"
                coverage_dir.mkdir()
                env["NODE_V8_COVERAGE"] = str(coverage_dir)
            if dedicated:
                runner_visible = runtime.SANDBOX_WORK_ROOT / "runner.mjs"
                cmd = runtime.wrap_with_sandbox(
                    [node_exe, str(runner_visible), str(cfg)], sandbox_mode="bwrap", rw_dirs=[run_dir],
                    ro_mounts=[(stage, visible), (modules, visible / "node_modules"),
                               (runner_script, runner_visible)],
                    cwd=visible, probe=sandbox,
                )[0]
            else:
                cmd = _fixture_command([node_exe, str(runner_script), str(cfg)], scratch_root, stage, sandbox)
            proc = subprocess.run(
                cmd,
                cwd=stage, env=env,
                capture_output=True, encoding="utf-8", errors="replace", timeout=timeout_seconds,
            )
            if coverage_reader is not None:
                coverage_reader(coverage_dir, visible)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error_kind": "timeout", "detail": f"fixture exceeded {timeout_seconds}s timeout"}
        except (OSError, ValueError, runtime.RuntimeSandboxError) as exc:
            return {"ok": False, "error_kind": "fixture_execution_error",
                    "detail": sanitize_message(str(exc), [scratch_root, consumer_root, vpy])}
        result = _read_fixture_result(proc, [scratch_root, consumer_root, vpy])
        if result.get("ok") and proc.returncode:
            detail = sanitize_message(proc.stderr or f"exit_code={proc.returncode}", [scratch_root, consumer_root, vpy])
            return {"ok": False, "error_kind": "fixture_execution_error", "detail": detail}
        return result


def run_fixture_once(
    *,
    vpy: Path,
    runner_script: Path,
    consumer_root: Path,
    fixture_abs: Path,
    entrypoint: str,
    inputs: dict[str, Any],
    env_vars: dict[str, str],
    scratch_root: Path,
    timeout_seconds: int,
    sandbox: dict[str, Any] | None = None,
    readonly_stage: bool = False,
    trace_reader: Any = None,
) -> dict[str, Any]:
    """Execute one trusted consumer fixture in isolated venv with scrubbed env & socket guard."""
    run_dir = Path(tempfile.mkdtemp(prefix="run_", dir=scratch_root))
    cfg_path = run_dir / "cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "consumer_root": str(consumer_root),
                "fixture_abs": str(fixture_abs),
                "entrypoint": entrypoint,
                "inputs": inputs,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    env = build_scrubbed_env(run_dir, extra_env=env_vars)
    try:
        command = [str(vpy), "-I", "-B", str(runner_script), str(cfg_path)]
        if readonly_stage:
            command = runtime.wrap_with_sandbox(
                command, sandbox_mode="bwrap", rw_dirs=[run_dir],
                ro_dirs=[consumer_root, vpy.parent.parent, runner_script], cwd=consumer_root, probe=sandbox,
            )[0]
        else:
            command = _fixture_command(command, scratch_root, consumer_root, sandbox, vpy)
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error_kind": "timeout", "detail": f"fixture exceeded {timeout_seconds}s timeout"}
    except runtime.RuntimeSandboxError as exc:
        raise KeelpinError(f"cannot configure bwrap sandbox: {exc}") from exc

    if trace_reader is not None:
        trace_reader(run_dir)
    return _read_fixture_result(proc, [scratch_root, consumer_root])


def _read_fixture_result(proc: subprocess.CompletedProcess[str], scratch_dirs: list[Path]) -> dict[str, Any]:
    marker = "__KEELPIN_RESULT__:"
    payload: dict[str, Any] | None = None
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith(marker):
            try:
                payload = load_strict_json(line[len(marker) :])
            except Exception as exc:
                return {"ok": False, "error_kind": "fixture_execution_error", "detail": f"invalid runner JSON: {exc}"}
            break

    if payload is None:
        detail = sanitize_message(proc.stderr or proc.stdout or f"exit_code={proc.returncode}", scratch_dirs)
        return {"ok": False, "error_kind": "fixture_execution_error", "detail": detail}

    if not payload.get("ok"):
        ek = payload.get("error_kind", "fixture_execution_error")
        et = payload.get("error_type", "Error")
        em = sanitize_message(str(payload.get("error_message", "")), scratch_dirs)
        return {"ok": False, "error_kind": ek, "error_type": et, "detail": f"{et}: {em}" if em else et}

    return {"ok": True, "value": payload["value"]}


def interpret_observation(
    comparison: dict[str, Any], raw_value: Any
) -> tuple[bool, bool | None, Any, str | None, str | None]:
    """Validate fixture return shape against comparison.mode.

    Returns (valid, holds, observed, detail, error_reason).
    """
    mode = comparison["mode"]
    if mode == "exact_match":
        expected = comparison["expected"]
        holds = canonical_json(raw_value) == canonical_json(expected)
        return True, holds, raw_value, None, None

    if mode == "predicate":
        if not isinstance(raw_value, dict) or "satisfied" not in raw_value or "observed" not in raw_value:
            return (
                False,
                None,
                None,
                "comparison mode 'predicate' requires fixture to return dict with 'satisfied' (bool) and 'observed'",
                "fixture_execution_error",
            )
        sat = raw_value["satisfied"]
        if not isinstance(sat, bool):
            return False, None, None, "'satisfied' must be a boolean", "fixture_execution_error"
        detail = raw_value.get("detail")
        if detail is not None and not isinstance(detail, str):
            detail = str(detail)
        return True, sat, raw_value["observed"], detail, None

    if mode == "equal_observation":
        if not isinstance(raw_value, dict) or "ok" not in raw_value or "observed" not in raw_value:
            return (
                False,
                None,
                None,
                "comparison mode 'equal_observation' requires fixture to return dict with 'ok' (bool) and 'observed'",
                "fixture_execution_error",
            )
        ok_flag = raw_value["ok"]
        if not isinstance(ok_flag, bool):
            return False, None, None, "'ok' must be a boolean", "fixture_execution_error"
        detail = raw_value.get("detail")
        if detail is not None and not isinstance(detail, str):
            detail = str(detail)
        return True, ok_flag, raw_value["observed"], detail, None

    return False, None, None, f"unknown comparison mode {mode!r}", "fixture_execution_error"


def classify_cell(
    comparison: dict[str, Any],
    base_res: dict[str, Any],
    cand_res: dict[str, Any],
) -> tuple[str, str, str, dict[str, Any], dict[str, Any]]:
    """Apply Keelpin's 4-quadrant fail-closed truth table.

    Returns (status, change_kind, reason, base_side_fields, cand_side_fields).
    """
    mode = comparison["mode"]
    allow_drift = bool(comparison.get("allow_observation_drift", False))

    def _side_err(res: dict[str, Any]) -> dict[str, Any]:
        return {
            "executed": res.get("error_kind") != "timeout",
            "holds": None,
            "observed": None,
            "detail": res.get("detail"),
        }

    # Check infrastructure / timeout / network / stability errors first.
    for side_res in (base_res, cand_res):
        ek = side_res.get("error_kind")
        if ek == "timeout":
            return "non verificato", "none", "fixture_timeout", _side_err(base_res), _side_err(cand_res)
        if ek == "network_blocked":
            return "non verificato", "none", "network_blocked", _side_err(base_res), _side_err(cand_res)
        if ek == "observation_unstable":
            return "non verificato", "none", "observation_unstable", _side_err(base_res), _side_err(cand_res)
        if ek in ("fixture_load_error", "fixture_execution_error", "non_canonical_output"):
            return "non verificato", "none", "fixture_execution_error", _side_err(base_res), _side_err(cand_res)

    base_ok = bool(base_res.get("ok"))
    cand_ok = bool(cand_res.get("ok"))

    if not base_ok and not cand_ok:
        # Never treat two identical failures as preservato!
        return "non verificato", "none", "both_sides_failed", _side_err(base_res), _side_err(cand_res)

    if not base_ok and cand_ok:
        return "non verificato", "none", "baseline_execution_error", _side_err(base_res), _side_err(cand_res)

    b_valid, b_holds, b_obs, b_detail, b_err = interpret_observation(comparison, base_res["value"])
    if not b_valid:
        return (
            "non verificato",
            "none",
            b_err or "fixture_execution_error",
            {"executed": True, "holds": None, "observed": None, "detail": b_detail},
            _side_err(cand_res),
        )

    b_side = {"executed": True, "holds": b_holds, "observed": b_obs, "detail": b_detail}

    if base_ok and not cand_ok:
        # Base ran cleanly; candidate raised a runtime exception inside observe().
        c_side = {
            "executed": True,
            "holds": False,
            "observed": {
                "exception_type": cand_res.get("error_type", "Exception"),
                "message": cand_res.get("detail"),
            },
            "detail": cand_res.get("detail"),
        }
        if b_holds:
            return "modificato", "regression", "candidate_raised_exception", b_side, c_side
        return "modificato", "changed_while_unsatisfied", "candidate_raised_exception", b_side, c_side

    c_valid, c_holds, c_obs, c_detail, c_err = interpret_observation(comparison, cand_res["value"])
    if not c_valid:
        return (
            "non verificato",
            "none",
            c_err or "fixture_execution_error",
            b_side,
            {"executed": True, "holds": None, "observed": None, "detail": c_detail},
        )

    c_side = {"executed": True, "holds": c_holds, "observed": c_obs, "detail": c_detail}
    same_obs = canonical_json(b_obs) == canonical_json(c_obs)

    if b_holds and c_holds:
        if same_obs:
            return "preservato", "none", "property_preserved", b_side, c_side
        if mode == "predicate" and allow_drift:
            return "preservato", "none", "property_preserved_within_predicate", b_side, c_side
        if mode == "equal_observation":
            return "modificato", "behavioral_shift", "observation_changed", b_side, c_side
        return "modificato", "behavioral_shift", "observation_changed_while_predicate_held", b_side, c_side

    if b_holds and not c_holds:
        return "modificato", "regression", "property_regressed", b_side, c_side

    if not b_holds and c_holds:
        return "modificato", "improvement", "property_now_satisfied", b_side, c_side

    # Both sides failed the property (b_holds == False and c_holds == False)
    if same_obs:
        return "non verificato", "none", "baseline_not_demonstrated", b_side, c_side
    return "modificato", "changed_while_unsatisfied", "observation_changed_baseline_unsatisfied", b_side, c_side


def _check_exact_keys(obj: Any, expected: set[str], label: str, errors: list[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{label} must be an object")
        return False
    missing = sorted(expected - set(obj.keys()))
    extra = sorted(set(obj.keys()) - expected)
    if missing:
        errors.append(f"{label} missing required fields: {', '.join(missing)}")
    if extra:
        errors.append(f"{label} contains unknown fields (additionalProperties=false): {', '.join(extra)}")
    return not missing and not extra


def _lock_environment_artifacts(
    lock: dict[str, Any], version: str, environment: dict[str, Any]
) -> list[tuple[str, str, str, str | None, str | None, str]]:
    dep = lock["dependency"]["name"]
    pin = next((p for p in lock["pinned_versions"] if p["version"] == version), None)
    env_id = environment.get("id")
    target = next((a for a in pin["artifacts"] if a["environment"] == env_id), None) if pin else None
    if target is None:
        return [("target", dep, version, None, None, "")]
    return [
        ("target", dep, version, target["filename"], target["sha256"], ""),
        *(("transitive", a["name"], a["version"], a["filename"], a["sha256"], a.get("install_path", ""))
          for a in pin.get("dependencies", []) if a["environment"] == env_id),
        *(("base_env", a["name"], a["version"], a["filename"], a["sha256"], a.get("install_path", ""))
          for a in environment.get("base_artifacts", [])),
    ]


def _artifact_record(
    role: str, pkg: str, ver: str, env: str, filename: str | None, expected: str | None,
    location: str, find_links: list[Path], **fields: Any,
) -> dict[str, Any]:
    path = find_artifact_path(find_links, filename) if filename else None
    try:
        actual = sha256_file(path) if path else None
    except OSError:
        actual = None
    return {
        **fields, "role": role, "package": pkg, "version": ver, "environment": env,
        "filename": filename, "expected_sha256": expected, "actual_sha256": actual,
        "verified": expected is not None and actual == expected,
        **({"install_path": location} if location else {}),
    }


def _expected_lock_artifacts(
    lock: dict[str, Any],
    base_version: str,
    candidate_version: str,
    selected_envs: list[str],
) -> dict:
    """Bind each artifact's identity (including its optional install path) to its pin."""
    env_map = {e["id"]: e for e in lock["environments"]}
    expected = {}

    for env_id in selected_envs:
        env_cfg = env_map.get(env_id, {})
        for side, ver in (("base", base_version), ("candidate", candidate_version)):
            for role, package, version, filename, digest, location in _lock_environment_artifacts(lock, ver, env_cfg):
                expected[(env_id, side, role, package, version, location)] = (filename, digest)
    return expected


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

    runtime_fields = {"node_version", "npm_version"} if lock["ecosystem"] == "node" else {"python_version", "pip_version"}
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
    if lock["ecosystem"] == "node":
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
    bwrap = isinstance(execution_manifest, dict) and execution_manifest.get("isolation_mode") == BWRAP_MODES[0]
    if bwrap or lock["ecosystem"] == "node":
        limitations = report.get("limitations")
        if (not isinstance(limitations, list) or not all(isinstance(limit, str) for limit in limitations)
                or not set(_runtime_limitations(lock["ecosystem"], bwrap=bwrap)) <= set(limitations)):
            errors.append("limitations must state the tested scope, isolation boundary and lack of authority")
    _check_exact_keys(report.get("verifier"), {"checked", "ok", "errors"}, "verifier", errors)

    selected_envs_list = scope.get("environments", [])
    selected_envs = set(selected_envs_list)
    base_version = str(scope.get("base_version", ""))
    cand_version = str(scope.get("candidate_version", ""))

    # Hole A fix: bind artifacts[] strictly to lock["pinned_versions"] and lock["environments"]
    expected_arts = _expected_lock_artifacts(lock, base_version, cand_version, sorted(selected_envs))
    target_sha_lookup: dict[tuple[str, str], str | None] = {}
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
            if art["verified"]:
                if not art["filename"] or not art["expected_sha256"] or art["actual_sha256"] != art["expected_sha256"]:
                    errors.append(f"{ap}: verified artifact must have actual_sha256 == expected_sha256")
            if art["verified"] is True and exp_fn and exp_sha and art["actual_sha256"] == exp_sha:
                verified_art_keys.add(akey)
            if find_links is not None and art["verified"] and art["filename"]:
                ap_disk = find_artifact_path(find_links, art["filename"])
                if ap_disk is None:
                    errors.append(f"{ap}: marked verified but missing in find-links: {art['filename']}")
                else:
                    disk_sha = sha256_file(ap_disk)
                    if disk_sha != art["expected_sha256"]:
                        kind = "tarball" if lock["ecosystem"] == "node" else "wheel"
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
        exp_cand_sha = target_sha_lookup.get(("candidate", eid))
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


def _compact_json(value: Any, max_len: int = 80) -> str:
    if value is None:
        return "null"
    txt = canonical_json(value)
    if len(txt) > max_len:
        return txt[: max_len - 3] + "..."
    return txt


def _lock_inputs_map(lock: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(lock, dict):
        return {}
    return {
        p["id"]: p.get("inputs")
        for p in lock.get("properties", [])
        if isinstance(p, dict) and isinstance(p.get("id"), str) and p.get("inputs")
    }


def render_markdown_card(report: dict[str, Any], *, lock: dict[str, Any] | None = None) -> str:
    scope = report["scope"]
    consumer = report["consumer"]
    attribution = report["attribution"]
    summary = report["summary"]
    em = report["execution_manifest"]
    prop_inputs = _lock_inputs_map(lock)
    execution = (
        f"Node `{em['node_version']}` · npm `{em['npm_version']}`" if scope["ecosystem"] == "node"
        else f"Python `{em['python_version']}` · pip `{em['pip_version']}`"
    )

    lines: list[str] = [
        f"# Keelpin Compare — `{scope['dependency']}` `{scope['base_version']}` -> `{scope['candidate_version']}`",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Overall status | **{summary['overall_status']}** (`preservato`: {summary['counts']['preservato']}, `modificato`: {summary['counts']['modificato']}, `non verificato`: {summary['counts']['non verificato']}) |",
        f"| Completion / Authority | `completion_state: {report['completion_state']}` · `owner_decision: null` · `action_authority: none` |",
        f"| Scope | `{scope['quantifier']}` · `{scope['ecosystem']}`/`{scope['package_manager']}` · envs: `{', '.join(scope['environments'])}` |",
        f"| Consumer snapshot | `{consumer['snapshot_kind']}` · base `{consumer['base_snapshot'][:19]}` · candidate `{consumer['candidate_snapshot'][:19]}` |",
        f"| Lockfile | `{consumer['lock_path']}` (`{consumer['lock_source']}` · `{consumer['lock_sha256'][:23]}...`) |",
        f"| Attribution | `clean={str(attribution['clean']).lower()}` · lockfile changes: `{len(attribution['lockfile_changes'])}` · non-dependency changes: `{len(attribution['non_dependency_changes'])}` |",
        f"| Execution | {execution} · `{em['platform']}` · repeats=`{em['repeats']}` · cache=`{str(em['cache_used']).lower()}` |",
        f"| Verifier | `checked={str(report['verifier']['checked']).lower()}` · `ok={str(report['verifier']['ok']).lower()}` |",
        "",
        "## Property Matrix",
        "",
        "| Property | Environment | Status | Change | Reason | Base | Candidate |",
        "|---|---|---|---|---|---|---|",
    ]

    for row in report["matrix"]:
        b_cell = f"`{_compact_json(row['base']['observed'])}`" if row["base"]["observed"] is not None else f"`{row['base']['detail'] or 'n/a'}`"
        c_cell = f"`{_compact_json(row['candidate']['observed'])}`" if row["candidate"]["observed"] is not None else f"`{row['candidate']['detail'] or 'n/a'}`"
        lines.append(
            f"| `{row['property_id']}` | `{row['environment']}` | **{row['status']}** | `{row['change_kind']}` | `{row['reason']}` | {b_cell} | {c_cell} |"
        )

    flagged = [r for r in report["matrix"] if r["status"] != "preservato"]
    if flagged:
        lines.extend(["", "## Findings Requiring Owner Review", ""])
        for row in flagged:
            lines.append(
                f"- **`{row['property_id']}`** (`{row['environment']}`): **{row['status']}** "
                f"(`change_kind: {row['change_kind']}`, `reason: {row['reason']}`)"
            )
            lines.append(
                f"  - Fixture: `{row['fixture']['path']}` (verified=`{str(row['fixture']['verified']).lower()}`)"
            )
            if row["property_id"] in prop_inputs:
                lines.append(f"  - Input: `{_compact_json(prop_inputs[row['property_id']], 160)}`")
            lines.append(
                f"  - Base (`{row['base']['version']}`): executed=`{str(row['base']['executed']).lower()}`, holds=`{canonical_json(row['base']['holds'])}`, observed=`{_compact_json(row['base']['observed'], 160)}`"
            )
            lines.append(
                f"  - Candidate (`{row['candidate']['version']}`): executed=`{str(row['candidate']['executed']).lower()}`, holds=`{canonical_json(row['candidate']['holds'])}`, observed=`{_compact_json(row['candidate']['observed'], 160)}`"
            )

    if attribution["non_dependency_changes"]:
        lines.extend(["", "## Attribution Warning", ""])
        lines.append(
            "Non-dependency files changed between base and candidate snapshots: "
            + ", ".join(f"`{p}`" for p in attribution["non_dependency_changes"])
            + "."
        )

    lines.extend(["", "## Claim Limits", ""])
    for lim in report["limitations"]:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"


def _assert_outside_repo(path: Path, repo_root: Path, flag_name: str) -> None:
    resolved = path.resolve()
    if resolved == repo_root or resolved.is_relative_to(repo_root):
        raise KeelpinError(
            f"refusing to write {flag_name} inside the consumer repository ({repo_root}); pass an explicit path outside --repo"
        )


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
            node = lock["ecosystem"] == "node"
            manifest_rel = lock["dependency"]["manifest"]
            manifest_parent = Path(manifest_rel).parent
            allowed_native_locks = {
                (manifest_parent / name).as_posix() if str(manifest_parent) != "." else name
                for name in (NPM_LOCK_FILENAMES if node else NATIVE_LOCK_FILENAMES)
            }

            diff_res = run_git(repo_root, ["diff", "--name-only", base_sha, cand_sha])
            if diff_res.returncode != 0:
                raise KeelpinError(f"git diff failed: {diff_res.stderr.strip()}")
            changed = sorted(line.strip() for line in diff_res.stdout.splitlines() if line.strip())

            for rel_p in changed:
                if rel_p == manifest_rel:
                    dependency_manifest_changes.append(rel_p)
                    if node:
                        non_dependency_changes.extend(check_package_json_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        ))
                    elif Path(manifest_rel).name.lower() == "pyproject.toml":
                        extra_manifest_diffs = check_pyproject_target_only_change(
                            base_export / manifest_rel, cand_export / manifest_rel, dep_name
                        )
                        non_dependency_changes.extend(extra_manifest_diffs)
                elif rel_p in allowed_native_locks:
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

            if node:
                base_version = parse_exact_node_dependency_version(base_export / manifest_rel, dep_name)
                cand_version = parse_exact_node_dependency_version(cand_export / manifest_rel, dep_name)
                if not base_version or not cand_version:
                    raise KeelpinError(f"both committed {manifest_rel} snapshots must exactly pin {dep_name!r}")
                if ((args.base_version and args.base_version != base_version)
                        or (args.candidate_version and args.candidate_version != cand_version)):
                    raise KeelpinError("explicit versions do not match exact committed npm pins")
            else:
                base_version = args.base_version or parse_exact_dependency_version(base_export / manifest_rel, dep_name)
                cand_version = args.candidate_version or parse_exact_dependency_version(cand_export / manifest_rel, dep_name)
            if not base_version:
                raise KeelpinError(
                    f"unable to determine exact ==version for {dep_name!r} in base {manifest_rel}; pass --base-version explicitly"
                )
            if not cand_version:
                raise KeelpinError(
                    f"unable to determine exact ==version for {dep_name!r} in candidate {manifest_rel}; pass --candidate-version explicitly"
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

        node = lock["ecosystem"] == "node"
        info = _inspect_runtime(args, node)
        runtime_version = info["node_version" if node else "version_str"]
        manager_version = info["npm_version" if node else "pip_version"] or "unavailable"
        plat_str = f"{info['platform']}-{info.get('machine', platform.machine())}"
        runner_script = scratch / ("runner.mjs" if node else "runner.py")
        runner_script.write_text(runtime.NODE_RUNNER_CODE if node else runtime.PYTHON_RUNNER_CODE, encoding="utf-8")
        run_once = run_node_fixture_once if node else run_fixture_once
        requires_key = "node_requires" if node else "python_requires"
        artifact_kind = "tarball" if node else "wheel"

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
            env_compat = env_cfg["platform"] in ("any", info["platform"]) and (
                node_satisfies_requires(runtime_version, env_cfg[requires_key]) if node
                else python_satisfies_requires(info["version_tuple"], env_cfg[requires_key])
            )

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
                records = [_artifact_record(role, pkg, version, env_id, fn, sha, location, find_links, side=side)
                           for role, pkg, version, fn, sha, location in items]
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
                if not node and (detail := _verified_wheel_abi_error(records, info)):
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
                    ok_env, vpy, err_detail, hit = prepare_isolated_node_env(
                        env_dir=info["venv_dir"], artifacts=info["artifacts"], find_links=find_links,
                        runtime_info=info_runtime, cache_dir=cache_dir,
                    )
                    hit = ok_env and cache_dir is not None and vpy.is_relative_to(cache_dir)
                else:
                    ok_env, vpy, err_detail, hit = prepare_isolated_venv(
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
            ("node_version" if node else "python_version"): runtime_version,
            "platform": plat_str,
            ("npm_version" if node else "pip_version"): manager_version,
            "isolation_mode": BWRAP_MODES[0] if sandbox["available"] else (
                NODE_ISOLATION_MODE if node else "venv_isolated_env_socket_guard"),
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
        "limitations": _runtime_limitations(lock["ecosystem"], bwrap=sandbox["available"]),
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


def _write_output(text: str, out_path: Path | None, *, force: bool) -> None:
    if out_path is None:
        sys.stdout.write(text)
        return
    if out_path.exists() and not force:
        raise KeelpinError(f"refusing to overwrite existing file without --force: {out_path}")
    if out_path.is_file() and out_path.stat().st_nlink > 1:
        raise KeelpinError(f"refusing to overwrite a hard-linked file: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")


def cmd_compare(args: argparse.Namespace) -> int:
    report, exit_code, lock = _execute_compare_with_lock(args)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        rendered = pretty_json(report)
    elif fmt == "brief":
        rendered = _import_sibling("keelpin_discover").render_brief_report(report, lock=lock)
    elif fmt == "md":
        rendered = render_markdown_card(report, lock=lock)
    else:
        rendered = render_markdown_card(report, lock=lock) + "\n```json\n" + pretty_json(report) + "```\n"
    _write_output(rendered, args.out, force=args.force)
    return exit_code


def cmd_verify(args: argparse.Namespace) -> int:
    if not args.report.is_file():
        raise KeelpinError(f"report file not found: {args.report}")
    try:
        report = load_strict_json(args.report.read_text(encoding="utf-8"))
    except Exception as exc:
        raise KeelpinError(f"failed to parse report JSON: {exc}") from exc

    lock, lock_sha256 = load_lock_file(args.lock.resolve())
    repo_root = args.repo.resolve() if args.repo else None
    find_links = [p.resolve() for p in args.find_links] if args.find_links else None
    fixtures_dir = _fixtures_directory(args)
    schema = report.get("schema") if isinstance(report, dict) else None
    if args.plan is not None and schema != "keelpin.delete-check/2":
        errors = ["--plan applies only to delete-check/2"]
    elif schema == COMPARE_SCHEMA:
        errors = verify_compare_report(report, lock, lock_sha256, repo_root=repo_root, find_links=find_links,
                                       fixtures_dir=fixtures_dir)
    elif schema == DELETE_CHECK_SCHEMA:
        errors = verify_delete_check_report(report, lock, lock_sha256, repo_root=repo_root, find_links=find_links,
                                            fixtures_dir=fixtures_dir)
    elif schema == "keelpin.delete-check/2":
        removal = _import_sibling("keelpin_removal")
        errors = removal.verify_delete_v2(
            report, lock, lock_sha256, repo_root=repo_root, find_links=find_links, fixtures_dir=fixtures_dir,
        )
        if not errors and args.plan is not None:
            try:
                removal.bind_plan(report, lock, args.plan.read_bytes())
            except (KeelpinError, OSError, ValueError) as exc:
                errors = [str(exc)]
    else:
        errors = [f"unsupported report schema: {schema!r}"]
    ok = len(errors) == 0
    result = {
        "schema": "keelpin.verify/1",
        "ok": ok,
        "owner_decision": None,
        "action_authority": "none",
        "lock_sha256": lock_sha256,
        "error_count": len(errors),
        "errors": errors,
        **({"quantifier": "tested_cases", "verification_levels": [
            "structural", *(["materialized"] if repo_root else []), *(["artifacts"] if find_links else []),
            *(["external_plan"] if args.plan else []),
        ] if ok else []} if schema == "keelpin.delete-check/2" else {}),
    }
    if args.json:
        sys.stdout.write(pretty_json(result))
    else:
        if ok:
            sys.stdout.write(f"VALID: report verified against lock ({lock_sha256[:23]}...); owner_decision=null.\n")
        else:
            sys.stdout.write("INVALID:\n" + "\n".join(f"- {e}" for e in errors) + "\n")
    return 0 if ok else EXIT_MODIFICATO


def _discover_wheel(find_links: list[Path], dep_name: str, version: str, *, compat=None) -> Path:
    norm_prefix = normalize_pep503(dep_name).replace("-", "_")
    matches: list[Path] = []
    for root in find_links:
        for whl in sorted(root.glob("*.whl")):
            parts = whl.name.split("-")
            if (len(parts) >= 3 and normalize_pep503(parts[0]).replace("-", "_") == norm_prefix
                    and parts[1] == version and (compat is None or compat(whl))):
                matches.append(whl)
    if not matches:
        raise KeelpinError(f"no wheel matching {dep_name}=={version} found in --find-links")
    if len(matches) > 1:
        raise KeelpinError(
            f"multiple wheels match {dep_name}=={version} ({', '.join(m.name for m in matches)}); disambiguate wheelhouse"
        )
    return matches[0]


def _discover_artifact(find_links: list[Path], dep_name: str, version: str, *, node: bool) -> Path:
    if not node:
        return _discover_wheel(find_links, dep_name, version)
    if not NPM_NAME_RE.fullmatch(dep_name) or not NPM_VERSION_RE.fullmatch(version):
        raise KeelpinError("Node pins require a valid npm name and exact SemVer version")
    matches = set()
    for directory in find_links:
        for path in directory.glob("*.tgz"):
            try:
                data = _read_node_tarball_manifest(path)
            except (OSError, KeyError, ValueError, tarfile.TarError, KeelpinError):
                continue
            if data.get("name") == dep_name and data.get("version") == version:
                matches.add(path)
    if not matches:
        raise KeelpinError(f"no npm tarball matching {dep_name}@{version} found in --find-links")
    if len(matches) > 1:
        raise KeelpinError(f"multiple npm tarballs match {dep_name}@{version}; disambiguate --find-links")
    return matches.pop()


def cmd_validate_lock(args: argparse.Namespace) -> int:
    lock_path = args.lock.resolve()
    if not lock_path.is_file():
        raise KeelpinError(f"lockfile not found: {lock_path}")
    raw = lock_path.read_bytes()
    lock_sha256 = sha256_bytes(raw)
    try:
        data = load_strict_json(raw.decode("utf-8"))
    except Exception as exc:
        raise KeelpinError(f"failed to parse lockfile JSON: {exc}") from exc

    errors = validate_lock_data(data)
    fixtures_dir = _fixtures_directory(args)
    if not errors and (args.repo is not None or fixtures_dir is not None):
        repo_root = args.repo.resolve() if args.repo is not None else fixtures_dir
        assert repo_root is not None
        pins = [(prop["fixture"]["path"], prop["fixture"]["sha256"], "fixture") for prop in data["properties"]]
        if fixtures_dir is not None:
            pins.extend((sel["without_patch_path"], sel["without_patch_sha256"], "workaround_patch")
                        for item in data["workarounds"] if (sel := item["selectors"])["kind"] == "patch")
        for relative, expected, label in pins:
            _, _, error = _delete_pinned_path(repo_root, relative, expected, label, fixtures_dir=fixtures_dir)
            if error:
                errors.append(f"{error} on disk: {relative}")
        for env in data["environments"]:
            if args.repo is not None and "base_requirements" in env:
                brp = repo_root / env["base_requirements"]["path"]
                if not brp.is_file():
                    errors.append(f"missing base_requirements on disk: {env['base_requirements']['path']}")
                elif sha256_file(brp) != env["base_requirements"]["sha256"]:
                    errors.append(f"base_requirements SHA-256 mismatch on disk: {env['base_requirements']['path']}")
    if not errors and args.find_links:
        fls = [p.resolve() for p in args.find_links]
        kind = "tarball" if data["ecosystem"] == "node" else "wheel"
        for pv in data["pinned_versions"]:
            for art in pv["artifacts"]:
                ap = find_artifact_path(fls, art["filename"])
                if ap is None:
                    errors.append(f"missing {kind} artifact in --find-links: {art['filename']}")
                elif sha256_file(ap) != art["sha256"]:
                    errors.append(f"{kind} SHA-256 mismatch: {art['filename']}")
            for dep_w in pv.get("dependencies", []):
                ap = find_artifact_path(fls, dep_w["filename"])
                if ap is None:
                    errors.append(f"missing transitive {kind} in --find-links: {dep_w['filename']}")
                elif sha256_file(ap) != dep_w["sha256"]:
                    errors.append(f"transitive {kind} SHA-256 mismatch: {dep_w['filename']}")
        for env in data["environments"]:
            for ba in env.get("base_artifacts", []):
                ap = find_artifact_path(fls, ba["filename"])
                if ap is None:
                    errors.append(f"missing base_artifact {kind} in --find-links: {ba['filename']}")
                elif sha256_file(ap) != ba["sha256"]:
                    errors.append(f"base_artifact {kind} SHA-256 mismatch: {ba['filename']}")

    ok = len(errors) == 0
    result = {
        "schema": "keelpin.validate-lock/1",
        "ok": ok,
        "lock_sha256": lock_sha256,
        "error_count": len(errors),
        "errors": errors,
    }
    if args.json:
        sys.stdout.write(pretty_json(result))
    else:
        if ok:
            sys.stdout.write(f"VALID: {lock_path.name} ({lock_sha256[:23]}...)\n")
        else:
            sys.stdout.write("INVALID:\n" + "\n".join(f"- {e}" for e in errors) + "\n")
    return 0 if ok else EXIT_MODIFICATO


def build_draft_lock(args: argparse.Namespace) -> tuple[dict, int]:
    """Assemble a schema-valid keelpin.lock/1 draft without writing it."""
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise KeelpinError(f"consumer repository directory not found: {repo_root}")
    if args.out is not None:
        _assert_outside_repo(args.out, repo_root, "--out")
    fixtures_dir = _fixtures_directory(args)

    find_links = [p.resolve() for p in args.find_links]
    for fl in find_links:
        if not fl.is_dir():
            raise KeelpinError(f"--find-links directory not found: {fl}")

    native_name = args.from_native_lock.name if args.from_native_lock is not None else None
    ecosystem = args.ecosystem or (
        "node" if args.node_requires is not None or Path(args.manifest or "").name == "package.json"
        or args.package_manager == "npm" or native_name in NPM_LOCK_FILENAMES
        or (args.auto and args.manifest is None and args.python_requires is None
            and args.package_manager is None and (repo_root / "package.json").is_file()
            and not (repo_root / "pyproject.toml").is_file()) else "python"
    )
    node = ecosystem == "node"
    manager = "npm" if node else "pip"
    if args.package_manager and args.package_manager != manager:
        raise KeelpinError(f"{ecosystem} draft-lock requires {manager}")
    if (node and (args.python_requires is not None or args.base_requirements is not None)
            or not node and args.node_requires is not None):
        raise KeelpinError("draft-lock runtime and base-requirements options must match the ecosystem")
    env_id = args.env_id if args.env_id is not None else ("node20-any" if node else "py3-any")
    env_entry: dict[str, Any] = {
        "id": env_id,
        ("node_requires" if node else "python_requires"): (
            (args.node_requires if args.node_requires is not None else ">=20")
            if node else (args.python_requires if args.python_requires is not None else ">=3.11")
        ),
        "platform": args.platform,
        "env_vars": {"TZ": "UTC"},
    }
    if args.base_requirements is not None:
        br_rel = args.base_requirements.as_posix()
        if not is_safe_relative_path(br_rel):
            raise KeelpinError(f"--base-requirements must be a safe relative path inside --repo: {br_rel!r}")
        br_abs = repo_root / br_rel
        if not br_abs.is_file():
            raise KeelpinError(f"base_requirements file not found: {br_abs}")
        env_entry["base_requirements"] = {"path": br_rel, "sha256": sha256_file(br_abs)}

    manifest_rel = args.manifest if args.manifest is not None else ("package.json" if node else "pyproject.toml")
    wheel_compat = None
    hydrate_status = 0
    if args.from_native_lock is not None or args.auto:
        if not node:
            info = _inspect_runtime(args, node=False)
            def wheel_compat(path: Path) -> bool:
                return _wheel_abi_error(path.name, info) is None
        try:
            hydrated = _import_sibling("keelpin_native_locks").hydrate_base_artifacts(
                repo_root, ecosystem, args.dependency, find_links, native_lock_path=args.from_native_lock,
                manifest_rel=manifest_rel, wheel_compat_fn=wheel_compat, require_compatible_wheels=True,
            )
        except (OSError, ValueError) as exc:
            raise KeelpinError(f"cannot hydrate native lock: {exc}") from exc
        env_entry["base_artifacts"] = hydrated["base_artifacts"]
        if missing := hydrated["missing_from_find_links"]:
            packages = ", ".join(
                f"{item['name']}@{item['version']}" + (f" ({item['install_path']})" if "install_path" in item else "")
                for item in missing
            )
            print(f"{'error' if args.strict_hydrate else 'warning'}: no matching locked artifacts in --find-links: {packages}",
                  file=sys.stderr)
            if args.strict_hydrate:
                hydrate_status = EXIT_ERROR
    elif args.strict_hydrate:
        raise KeelpinError("--strict-hydrate requires --auto or --from-native-lock")

    pinned_versions: list[dict[str, Any]] = []
    for ver in args.version:
        artifact = (_discover_artifact(find_links, args.dependency, ver, node=True) if node
                    else _discover_wheel(find_links, args.dependency, ver, compat=wheel_compat))
        pinned_versions.append(
            {
                "version": ver,
                "artifacts": [
                    {
                        "environment": env_id,
                        "filename": artifact.name,
                        "sha256": sha256_file(artifact),
                    }
                ],
            }
        )

    properties: list[dict[str, Any]] = []
    for idx, spec in enumerate(args.fixture):
        if ":" in spec:
            fix_rel, entry = spec.rsplit(":", 1)
        else:
            fix_rel, entry = spec, "observe"
        if not is_safe_relative_path(fix_rel):
            raise KeelpinError(f"--fixture path must be relative inside --repo: {fix_rel!r}")
        fix_abs = _required_fixture_path(repo_root, fix_rel, fixtures_dir)
        stem_id = re.sub(r"[^a-z0-9._-]+", "-", Path(fix_rel).stem.lower()).strip("-") or f"prop-{idx + 1}"
        prop_id = stem_id if not any(p["id"] == stem_id for p in properties) else f"{stem_id}-{idx + 1}"
        comp: dict[str, Any] = {"mode": args.mode}
        if args.mode == "exact_match":
            comp["expected"] = {}
        properties.append(
            {
                "id": prop_id,
                "description": f"Consumer behavioral property observed by {fix_rel}:{entry}.",
                "observable": f"observable_{prop_id.replace('-', '_')}",
                "comparison": comp,
                "fixture": {
                    "path": fix_rel,
                    "sha256": sha256_file(fix_abs),
                    "entrypoint": entry,
                    "timeout_seconds": 15,
                },
                "environments": [env_id],
                "inputs": {},
            }
        )

    draft = {
        "schema": LOCK_SCHEMA,
        "ecosystem": ecosystem,
        "package_manager": manager,
        "dependency": {
            "name": args.dependency,
            "manifest": manifest_rel,
        },
        "environments": [env_entry],
        "pinned_versions": pinned_versions,
        "properties": properties,
        "workarounds": [],
    }
    errs = validate_lock_data(draft)
    if errs:
        raise KeelpinError("drafted lock failed schema validation:\n- " + "\n- ".join(errs))

    return draft, hydrate_status


def cmd_draft_lock(args: argparse.Namespace) -> int:
    draft, status = build_draft_lock(args)
    _write_output(pretty_json(draft), args.out, force=args.force)
    return status


def _required_fixture_path(root: Path, relative: str, fixtures_dir: Path | None) -> Path:
    try:
        path = _resolve_fixture_path(root, relative, fixtures_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        raise KeelpinError(f"invalid fixture or patch path: {relative!r}: {exc}") from exc
    if path is None:
        raise KeelpinError(f"fixture or patch file not found: {relative}")
    return path


def cmd_refresh_hashes(args: argparse.Namespace) -> int:
    """Recompute fixture, artifact and base-requirements digests and emit updated lock JSON."""
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise KeelpinError(f"consumer repository directory not found: {repo_root}")
    if args.out is not None:
        _assert_outside_repo(args.out, repo_root, "--out")

    lock_path = args.lock if args.lock.is_absolute() else (repo_root / args.lock)
    lock_path = lock_path.resolve()
    if args.out is not None and (args.out.resolve() == lock_path or args.out.is_symlink()
                                 or args.out.is_file() and args.out.stat().st_nlink > 1):
        raise KeelpinError("refusing to overwrite a lockfile, symlink or hard link with --out")
    lock, _ = load_lock_file(lock_path)
    updated = copy.deepcopy(lock)
    node = lock["ecosystem"] == "node"
    fixtures_dir = _fixtures_directory(args)
    artifact_kind = "tarball" if node else "wheel"

    find_links = [p.resolve() for p in args.find_links]
    for fl in find_links:
        if not fl.is_dir():
            raise KeelpinError(f"--find-links directory not found: {fl}")

    for prop in updated["properties"]:
        fp = _required_fixture_path(repo_root, prop["fixture"]["path"], fixtures_dir)
        prop["fixture"]["sha256"] = sha256_file(fp)
    if fixtures_dir is not None:
        for item in updated["workarounds"]:
            sel = item["selectors"]
            if sel["kind"] == "patch":
                path = _required_fixture_path(repo_root, sel["without_patch_path"], fixtures_dir)
                sel["without_patch_sha256"] = sha256_file(path)

    for env in updated["environments"]:
        if "base_requirements" in env:
            brp = repo_root / env["base_requirements"]["path"]
            if not brp.is_file():
                raise KeelpinError(f"base_requirements not found: {env['base_requirements']['path']}")
            env["base_requirements"]["sha256"] = sha256_file(brp)
        for ba in env.get("base_artifacts", []):
            ap = find_artifact_path(find_links, ba["filename"])
            if ap is None:
                raise KeelpinError(f"base_artifact {artifact_kind} not found in --find-links: {ba['filename']}")
            ba["sha256"] = sha256_file(ap)

    for pv in updated["pinned_versions"]:
        for art in pv["artifacts"]:
            ap = find_artifact_path(find_links, art["filename"])
            if ap is None:
                raise KeelpinError(f"{artifact_kind} not found in --find-links: {art['filename']}")
            art["sha256"] = sha256_file(ap)
        for dep_w in pv.get("dependencies", []):
            ap = find_artifact_path(find_links, dep_w["filename"])
            if ap is None:
                raise KeelpinError(f"transitive {artifact_kind} not found in --find-links: {dep_w['filename']}")
            dep_w["sha256"] = sha256_file(ap)

    dep_name = updated["dependency"]["name"]
    native = None
    if args.from_native_lock is not None or args.auto:
        native = _import_sibling("keelpin_authoring").locked_target_inventory(
            args, repo_root, updated, find_links,
        )
    existing_vers = {pv["version"] for pv in updated["pinned_versions"]}
    for new_ver in args.add_version:
        if new_ver in existing_vers:
            raise KeelpinError(f"version {new_ver!r} is already pinned in lockfile")
        if native is None:
            whl = _discover_artifact(find_links, dep_name, new_ver, node=node)
            sha256 = sha256_file(whl)
        else:
            choices = [item["local"] for item in native if item["version"] == new_ver and item["local"] is not None]
            if len(set(choices)) != 1:
                raise KeelpinError(f"version {new_ver!r} has no unique verified native-lock artifact in --find-links")
            whl, sha256 = choices[0]
        new_arts = [
            {
                "environment": env["id"],
                "filename": whl.name,
                "sha256": sha256,
            }
            for env in updated["environments"]
        ]
        updated["pinned_versions"].append({"version": new_ver, "artifacts": new_arts})
        existing_vers.add(new_ver)

    errs = validate_lock_data(updated)
    if errs:
        raise KeelpinError("refreshed lock failed schema validation:\n- " + "\n- ".join(errs))

    _write_output(pretty_json(updated), args.out, force=args.force)
    return 0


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


def _fixtures_directory(args: argparse.Namespace) -> Path | None:
    if args.fixtures_dir is None:
        return None
    directory = args.fixtures_dir.resolve()
    if not directory.is_dir():
        raise KeelpinError(f"--fixtures-dir directory not found: {directory}")
    return directory


def _resolve_fixture_path(root: Path | None, relative: str, fixtures_dir: Path | None) -> Path | None:
    if not is_safe_relative_path(relative):
        raise ValueError(f"unsafe relative path: {relative!r}")
    for base in (root, fixtures_dir):
        if base is None:
            continue
        original = base / relative
        path = original.resolve()
        if not path.is_relative_to(base):
            raise ValueError(f"path escapes fixture root: {relative!r}")
        if path.is_file():
            return path
        if path.exists() or original.is_symlink():
            return None
    return None


def _snapshot_pin_digest(
    repo: Path | None, snapshot: str | None, relative: str, fixtures_dir: Path | None,
) -> str | None:
    try:
        if repo is not None and snapshot is not None:
            if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", snapshot):
                return None
            result = run_git(repo, ["show", f"{snapshot}:./{relative}"], text=False)
            if result.returncode == 0:
                return sha256_bytes(result.stdout)
            if fixtures_dir is None or run_git(repo, ["cat-file", "-e", f"{snapshot}^{{commit}}"]).returncode != 0:
                return None
            # An overlay cannot replace a non-directory ancestor in the immutable tree.
            for parent in Path(relative).parents:
                if parent == Path("."):
                    continue
                entry = run_git(repo, ["--literal-pathspecs", "ls-tree", snapshot, "--", parent.as_posix()])
                if entry.returncode != 0 or (entry.stdout and not entry.stdout.startswith("040000 tree ")):
                    return None
            repo = None
        path = _resolve_fixture_path(repo, relative, fixtures_dir)
        return sha256_file(path) if path else None
    except (OSError, ValueError, RuntimeError):
        return None


def _delete_pinned_path(
    root: Path, relative: str, digest: str, label: str, *,
    fixtures_dir: Path | None = None, stage_overlay: bool = False,
) -> tuple[Path | None, str | None, str | None]:
    try:
        path = _resolve_fixture_path(root, relative, fixtures_dir)
        if path is None:
            return None, None, f"{label}_missing"
        if stage_overlay and not path.is_relative_to(root):
            data = path.read_bytes()
            actual = sha256_bytes(data)
            if actual == digest:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        else:
            actual = sha256_file(path)
    except (OSError, ValueError, RuntimeError):
        return None, None, f"{label}_path_invalid"
    return path, actual, None if actual == digest else f"{label}_digest_mismatch"


def _execution_map(args: argparse.Namespace, jobs: int, fn, values) -> list:
    if pool := getattr(args, "_scheduler", None):
        return list(pool.map(fn, values))
    with _import_sibling("keelpin_scheduler").scheduler(jobs) as pool:
        return list(pool.map(fn, values))


def _delete_prepare_venvs(
    args: argparse.Namespace, lock: dict[str, Any], scope: dict[str, Any],
    consumer_stage: Path, scratch: Path, find_links: list[Path], cache_dir: Path | None,
    manifest: dict[str, Any], info: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict]:
    groups = _delete_artifact_groups(lock, scope)
    node = lock["ecosystem"] == "node"
    environments = {e["id"]: e for e in lock["environments"]}
    artifacts = {}
    for items in groups.values():
        for key in items:
            if key in artifacts:
                continue
            artifacts[key] = _artifact_record(*key, find_links)

    abi_errors = {}
    if not node:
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
        if cfg["platform"] not in ("any", info["platform"]) or not (
            node_satisfies_requires(manifest["runtime_version"], cfg["node_requires"]) if node
            else python_satisfies_requires(info["version_tuple"], cfg["python_requires"])
        ):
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
                ok, vpy, _, _ = prepare_isolated_node_env(
                    env_dir=scratch / f"node_{cache_key}",
                    artifacts=[(pkg, ver, filename, digest, location)
                               for _, pkg, ver, _, filename, digest, location in items],
                    find_links=find_links, cache_dir=cache_dir, runtime_info=info,
                )
            else:
                ok, vpy, _, _ = prepare_isolated_venv(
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


def _delete_run_fixture(repeats: int, *, node: bool = False, **kwargs: Any) -> dict[str, Any]:
    first = None
    for _ in range(repeats):
        try:
            result = (run_node_fixture_once if node else run_fixture_once)(**kwargs)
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
                    args.repeats, node=node, vpy=state["vpy"], runner_script=runner,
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
        node = lock["ecosystem"] == "node"
        if kind == "directory_tree":
            snapshot = compute_directory_tree_sha256(stage, node=node)
        if not lock["workarounds"]:
            raise KeelpinError("delete-check requires at least one declared workaround")
        scope = {"quantifier": "tested_cases", "ecosystem": lock["ecosystem"],
                 "package_manager": lock["package_manager"], "dependency": lock["dependency"]["name"],
                 "supported_versions": sorted(set(versions or [p["version"] for p in lock["pinned_versions"]]))}
        for field, requested in (("workarounds", args.workaround), ("environments", args.environment)):
            declared = {item["id"] for item in lock[field]}
            unknown = set(requested) - declared
            if unknown:
                raise KeelpinError(f"unknown {field}: {', '.join(sorted(unknown))}")
            scope[field] = sorted(set(requested) or declared)
        info = _inspect_runtime(args, node)
        runtime_version = info["node_version" if node else "version_str"]
        manager_version = info["npm_version" if node else "pip_version"] or "unavailable"
        manifest = {
            "runtime_version": runtime_version, "platform": f"{info['platform']}-{info.get('machine', platform.machine())}",
            "package_manager_version": manager_version,
            "isolation_mode": BWRAP_MODES[0] if sandbox["available"] else (NODE_ISOLATION_MODE if node else "disposable_venv"),
            "network_access": BWRAP_MODES[1] if sandbox["available"] else (NODE_NETWORK_MODE if node else "blocked_python_level"),
            "repeats": args.repeats, "cache_used": False,
        }
        artifacts, states = _delete_prepare_venvs(args, lock, scope, stage, scratch, find_links, cache_dir, manifest, info)
        matrix = _delete_matrix(args, lock, scope, stage, scratch, states, cache_dir, fixtures_dir, sandbox, info)
    summary, summaries, drafts, proposed, completion = _delete_summaries(lock, scope, matrix)
    report = {
        "schema": DELETE_CHECK_SCHEMA, "mode": "delete-check", "completion_state": completion,
        "disposition": "generated" if args.out else "ephemeral", "owner_decision": None, "action_authority": "none",
        "scope": scope,
        "consumer": {"snapshot_kind": kind, "snapshot": snapshot, "lock_path": lock_rel,
                     "lock_source": lock_source, "lock_sha256": lock_sha},
        "execution_manifest": manifest, "artifacts": artifacts, "summary": summary,
        "workarounds_summary": summaries, "matrix": matrix, "removal_drafts": drafts,
        "proposed_lock_draft": proposed,
        "limitations": _delete_limitations(lock, scope, matrix, summaries, bwrap=sandbox["available"]),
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

    groups = _delete_artifact_groups(lock, scope)
    expected_artifacts = dict.fromkeys(key for group in groups.values() for key in group)
    artifact_fields = "role package version environment filename expected_sha256"
    artifacts = report["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(expected_artifacts):
        errors.append("artifacts do not cover the declared pins")
        return errors
    records = {}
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
        if actual is not None and (not digest(actual) or expected is None):
            errors.append(f"{label}.actual_sha256 invalid")
        binding(f"{label}.verified", record["verified"], expected is not None and expected == actual)
        if find_links is not None and record["verified"] is True and filename is not None:
            path = find_artifact_path(find_links, filename)
            try:
                binding(f"{label} on-disk digest", sha256_file(path) if path else None, expected)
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


def render_delete_check_markdown(report: dict[str, Any], *, lock: dict[str, Any] | None = None) -> str:
    def table(headers: tuple[str, ...], rows: Any) -> list[str]:
        def line(values: Any) -> str:
            cells = (str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\r", "").replace("\n", " ")
                     for v in values)
            return "| " + " | ".join(cells) + " |"
        return [line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)]

    scope, consumer, summary = report["scope"], report["consumer"], report["summary"]
    status, removable = summary["overall_status"], summary["removable_on_tested_matrix"]
    prop_inputs = _lock_inputs_map(lock)
    lines = ["# Keelpin delete-check — conditional certificate", "",
             "`owner_decision: null` · `action_authority: none` · `tested_cases`", "",
             *table(("Dependency", "Snapshot", "Lock SHA-256", "Status", "Individually removable on tested matrix"),
                    [(scope["dependency"], consumer["snapshot"], consumer["lock_sha256"], status, str(removable).lower())]),
             "", "## Per-workaround summary", "",
             *table(("Workaround", "Selector", "Status", "Verified versions", "Failing versions", "Unverified versions"),
                    [(w["workaround_id"], w["selector_kind"], w["status"], ", ".join(w["verified_versions"]),
                      ", ".join(w["failing_versions"]), ", ".join(w["unverified_versions"]))
                     for w in report["workarounds_summary"]]),
             "", "## Full tested matrix", "",
             *table(("Workaround", "Version", "Environment", "Property", "Status", "Change", "Reason", "With", "Without"),
                    [(r["workaround_id"], r["version"], r["environment"], r["property_id"], r["status"], r["change_kind"],
                      r["reason"], _compact_json(r["with_workaround"]["observed"]),
                      _compact_json(r["without_workaround"]["observed"])) for r in report["matrix"]])]
    flagged = [r for r in report["matrix"] if r["status"] != "preservato"]
    if flagged and prop_inputs:
        lines.extend(["", "## Discriminating inputs for non-preserved cells", ""])
        for row in flagged:
            if row["property_id"] in prop_inputs:
                lines.append(
                    f"- `{row['workaround_id']}` / `{row['version']}` / `{row['environment']}` / `{row['property_id']}` "
                    f"(`{row['reason']}`): input=`{_compact_json(prop_inputs[row['property_id']], 160)}` · "
                    f"with=`{_compact_json(row['with_workaround']['observed'], 100)}` vs "
                    f"without=`{_compact_json(row['without_workaround']['observed'], 100)}`"
                )
    lines.extend(["", "## Text-only removal drafts", ""])
    for draft in report["removal_drafts"]:
        lines.extend([f"### {draft['workaround_id']}", "",
                      f"Code reference: {draft['code_ref']}",
                      f"Eligible for owner review: {str(draft['eligible_for_owner_review']).lower()}.",
                      "", draft["summary"], "", *(f"- {step}" for step in draft["suggested_steps"]), ""])
    lines.extend(["## Claim limits", "", *(f"- {limit}" for limit in report["limitations"])])
    return "\n".join(lines) + "\n"


def cmd_delete_check(args: argparse.Namespace) -> int:
    try:
        report, exit_code, lock = _dispatch_delete_check(args)
        fmt = "json" if args.json else args.format
        if fmt == "brief":
            rendered = _import_sibling("keelpin_discover").render_brief_report(report, lock=lock)
        elif report["schema"] == "keelpin.delete-check/2":
            rendered = (pretty_json(report) if fmt == "json"
                        else _import_sibling("keelpin_removal").render_markdown(report))
        else:
            rendered = pretty_json(report) if fmt == "json" else render_delete_check_markdown(report, lock=lock)
        if fmt == "both" and report["schema"] == DELETE_CHECK_SCHEMA:
            rendered += "\n```json\n" + pretty_json(report) + "```\n"
        _write_output(rendered, args.out, force=args.force)
    except (OSError, subprocess.SubprocessError) as exc:
        raise KeelpinError(f"delete-check setup or output failed: {exc}") from exc
    return exit_code


def cmd_doctor(args: argparse.Namespace) -> int:
    discover = _import_sibling("keelpin_discover")
    report = discover.build_doctor_report(python_exe=args.python, node_exe=args.node)
    sys.stdout.write(pretty_json(report) if args.json else discover.render_doctor_text(report))
    return 0


def cmd_check_fixture(args: argparse.Namespace) -> int:
    inputs = load_strict_json(args.inputs_json)
    if not isinstance(inputs, dict):
        raise KeelpinError("--inputs-json must be a JSON object")
    discover = _import_sibling("keelpin_discover")
    report = discover.check_fixture_contract(args.fixture, args.entrypoint, args.mode, inputs=inputs,
                                             repo_root=args.repo, dry_run=args.dry_run)
    if args.json:
        sys.stdout.write(pretty_json(report))
    else:
        sys.stdout.write(("VALID" if report["ok"] else "INVALID") + f": {report['required_return']}\n")
        for error in report["errors"]:
            sys.stdout.write(f"- {error}\n")
    return EXIT_PRESERVATO if report["ok"] else EXIT_NON_VERIFICATO


class _SandboxAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if values != "local":
            runtime.require_edition(f"--sandbox {values}", "enterprise")
        setattr(namespace, self.dest, values)


def _run_pro(args: argparse.Namespace) -> int:
    feature = args.command
    plugin = runtime.edition_plugin("pro", feature)
    handler = getattr(plugin, f"run_{feature.replace('-', '_')}")
    return handler(args, sys.modules[__name__])


def build_parser(edition: str | None = None, *, configure_evidence: bool = True) -> argparse.ArgumentParser:
    if edition is None:
        edition = runtime.active_edition()
    parser, sub = root_parser(edition)

    cmp_p = add_command(sub, "compare")
    cmp_p.add_argument("--repo", type=Path, default=Path("."), help="consumer repository root (read-only)")
    cmp_p.add_argument("--lock", type=Path, required=True, help="path to behavior.lock.json (keelpin.lock/1)")
    cmp_p.add_argument(
        "--find-links",
        type=Path,
        action="append",
        required=True,
        help="directory containing pinned .whl or .tgz artifacts (repeatable)",
    )
    cmp_p.add_argument("--base", help="base Git ref (commit) for committed-bump comparison")
    cmp_p.add_argument("--candidate", help="candidate Git ref (commit) for committed-bump comparison")
    cmp_p.add_argument("--base-version", help="explicit base dependency version pinned in lock")
    cmp_p.add_argument("--candidate-version", help="explicit candidate dependency version pinned in lock")
    cmp_p.add_argument("--snapshot-ref", help="optional Git commit ref when using --base-version/--candidate-version")
    cmp_p.add_argument("--environment", action="append", default=[], help="filter to specific environment id(s)")
    cmp_p.add_argument("--repeats", type=int, default=1, help="repeat count per fixture to check stability (default: 1)")
    cmp_p.add_argument("--timeout", type=int, default=None, help="override fixture execution timeout in seconds")
    cmp_p.add_argument("--cache-dir", type=Path, default=None, help="optional isolated environment cache outside --repo")
    cmp_p.add_argument("--format", choices=("brief", "md", "json", "both"), default="md", help="output format (default: md)")
    cmp_p.add_argument("--json", action="store_true", help="shorthand for --format json")
    cmp_p.add_argument("--out", type=Path, default=None, help="explicit output file path outside --repo (default: stdout)")
    cmp_p.add_argument("--force", action="store_true", help="allow overwriting --out if it already exists")
    cmp_p.set_defaults(func=cmd_compare)

    ver_p = add_command(sub, "verify")
    ver_p.add_argument("--report", type=Path, required=True, help="path to a native JSON report")
    ver_p.add_argument("--lock", type=Path, required=True, help="path to behavior.lock.json")
    ver_p.add_argument("--plan", type=Path, help="bind the original external removal plan (/2)")
    ver_p.add_argument("--repo", type=Path, default=None, help="optional consumer repo root to re-hash fixtures")
    ver_p.add_argument("--find-links", type=Path, action="append", default=[], help="optional local artifact directories to re-hash")
    ver_p.add_argument("--json", action="store_true", help="emit JSON verification result")
    ver_p.set_defaults(func=cmd_verify)

    val_p = add_command(sub, "validate-lock")
    val_p.add_argument("--lock", type=Path, required=True, help="path to behavior.lock.json")
    val_p.add_argument("--repo", type=Path, default=None, help="optional consumer repo root to verify fixture digests")
    val_p.add_argument("--find-links", type=Path, action="append", default=[], help="optional local artifact directories to verify digests")
    val_p.add_argument("--json", action="store_true", help="emit JSON validation result")
    val_p.set_defaults(func=cmd_validate_lock)

    draft_p = add_command(sub, "draft-lock")
    draft_p.add_argument("--repo", type=Path, default=Path("."), help="consumer repository root (read-only)")
    draft_p.add_argument("--dependency", required=True, help="target dependency name")
    draft_p.add_argument("--ecosystem", choices=("python", "node"), help="adapter (default: python unless Node options are supplied)")
    draft_p.add_argument("--package-manager", choices=("pip", "npm"), help="optional explicit manager; must match the ecosystem")
    draft_p.add_argument("--manifest", help="relative manifest path (default: pyproject.toml or package.json)")
    draft_p.add_argument("--find-links", type=Path, action="append", required=True, help="local artifact directory")
    draft_p.add_argument("--version", action="append", required=True, help="exact dependency version to pin (repeatable)")
    draft_p.add_argument("--fixture", action="append", required=True, help="relative fixture spec path[:entrypoint] (repeatable)")
    draft_p.add_argument("--mode", choices=("exact_match", "predicate", "equal_observation"), default="predicate")
    draft_p.add_argument("--env-id", help="environment id (default: py3-any or node20-any)")
    draft_p.add_argument("--python-requires", help="PEP 440 python_requires (default: >=3.11)")
    draft_p.add_argument("--node-requires", help="numeric Node release comparisons (default: >=20)")
    draft_p.add_argument("--platform", choices=("any", "linux", "darwin", "win32"), default="any")
    draft_p.add_argument("--base-requirements", type=Path, default=None, help="optional relative requirements lock inside --repo")
    native_p = draft_p.add_mutually_exclusive_group()
    native_p.add_argument("--from-native-lock", type=Path, help="hydrate local artifacts from a native lock inside --repo")
    native_p.add_argument("--auto", action="store_true", help="discover the native lock for the selected manifest")
    draft_p.add_argument("--strict-hydrate", action="store_true", help="emit the draft but exit 3 if any locked artifacts are missing")
    draft_p.add_argument("--python", help="Python executable used to select ABI-compatible hydration wheels")
    draft_p.add_argument("--out", type=Path, default=None, help="explicit output file path outside --repo (default: stdout)")
    draft_p.add_argument("--force", action="store_true", help="allow overwriting --out if it already exists")
    draft_p.set_defaults(func=cmd_draft_lock)

    ref_p = add_command(sub, "refresh-hashes")
    ref_p.add_argument("--repo", type=Path, default=Path("."), help="consumer repository root (read-only)")
    ref_p.add_argument("--lock", type=Path, required=True, help="existing behavior.lock.json to refresh")
    ref_p.add_argument("--find-links", type=Path, action="append", required=True, help="local artifact directory")
    ref_p.add_argument("--add-version", action="append", default=[], help="new exact version to add from --find-links")
    native_anchor = ref_p.add_mutually_exclusive_group()
    native_anchor.add_argument("--from-native-lock", type=Path, help="require native-lock digest anchoring for added pins")
    native_anchor.add_argument("--auto", action="store_true", help="discover native lock for added pins")
    ref_p.add_argument("--out", type=Path, default=None, help="explicit output file path outside --repo (default: stdout)")
    ref_p.add_argument("--force", action="store_true", help="allow overwriting --out if it already exists")
    ref_p.set_defaults(func=cmd_refresh_hashes)
    authoring = _import_sibling("keelpin_authoring")
    authoring.add_commands(sub)

    del_p = add_command(sub, "delete-check")
    del_p.add_argument("--repo", type=Path, required=True, help="consumer repository root (read-only)")
    del_p.add_argument("--lock", type=Path, required=True, help="path to behavior.lock.json")
    del_p.add_argument("--find-links", type=Path, action="append", required=True, help="local artifact directory (repeatable)")
    del_p.add_argument("--supported-version", action="append", default=[], help="exact supported version (repeatable; default: all pins)")
    del_p.add_argument("--workaround", action="append", default=[], help="workaround id to test (repeatable)")
    del_p.add_argument("--schema-version", choices=("1", "2"), default="1", help="native delete report version")
    del_p.add_argument("--remove-set", action="append", default=[], help="exact comma-separated removal group, repeatable (/2)")
    del_p.add_argument("--removal-plan", type=Path, help="keelpin.removal-plan/1 JSON input (/2)")
    del_p.add_argument("--without-ref", action="append", default=[], help="immutable removal revision, optionally label=ref (/2)")
    del_p.add_argument("--control-version", action="append", default=[], help="pinned positive-control version (/2)")
    del_p.add_argument("--require-activation", action="store_true", help="require scoped activation evidence (/2)")
    del_p.add_argument("--jobs", type=int, help="maximum concurrent execution nodes (/2; default 1)")
    del_p.add_argument("--fail-fast", action="store_true", help="stop after the first canonical wave with a regression (/2)")
    del_p.add_argument("--environment", action="append", default=[], help="environment id to test (repeatable)")
    del_p.add_argument("--snapshot-ref", help="optional Git commit ref for the consumer snapshot")
    del_p.add_argument("--repeats", type=int, default=1, help="repeat count per fixture to check stability")
    del_p.add_argument("--timeout", type=int, help="override fixture execution timeout in seconds")
    del_p.add_argument("--cache-dir", type=Path, help="optional isolated environment cache outside --repo")
    del_p.add_argument("--format", choices=("brief", "md", "json", "both"), default="md", help="output format (default: md)")
    del_p.add_argument("--json", action="store_true", help="shorthand for --format json")
    del_p.add_argument("--out", type=Path, help="explicit output file outside --repo (default: stdout)")
    del_p.add_argument("--force", action="store_true", help="allow overwriting --out if it already exists")
    del_p.set_defaults(func=cmd_delete_check)

    bis_p = add_command(sub, "bisect")
    bis_p.add_argument("--repo", type=Path, default=Path("."))
    bis_p.add_argument("--lock", type=Path, required=True)
    bis_p.add_argument("--find-links", type=Path, action="append", required=True)
    bis_p.add_argument("--good-version", required=True)
    bis_p.add_argument("--bad-version", required=True)
    bis_p.add_argument("--versions", help="explicit comma-separated candidate order (default: sorted pins)")
    bis_p.add_argument("--exhaustive", action="store_true", help="evaluate every candidate in order instead of binary search")
    bis_p.add_argument("--snapshot-ref", help="optional Git commit ref for the consumer snapshot")
    bis_p.add_argument("--environment", action="append", default=[])
    bis_p.add_argument("--repeats", type=int, default=1)
    bis_p.add_argument("--timeout", type=int)
    bis_p.add_argument("--cache-dir", type=Path)
    bis_p.add_argument("--format", choices=("brief", "md", "json", "both"), default="brief")
    bis_p.add_argument("--json", action="store_true")
    bis_p.add_argument("--out", type=Path)
    bis_p.add_argument("--force", action="store_true")
    bis_p.set_defaults(func=_run_pro)

    scan_p = add_command(sub, "scan-workarounds")
    scan_p.add_argument("--repo", type=Path, default=Path("."))
    scan_p.add_argument("--dependency")
    scan_p.add_argument("--include-tests", action="store_true")
    scan_p.add_argument("--max-candidates", type=int, default=50)
    scan_p.add_argument("--format", choices=("md", "json"), default="md")
    scan_p.add_argument("--json", action="store_true")
    scan_p.add_argument("--out", type=Path)
    scan_p.add_argument("--force", action="store_true")
    scan_p.set_defaults(func=_run_pro)

    batch_p = add_command(sub, "batch")
    targets = batch_p.add_mutually_exclusive_group(required=True)
    targets.add_argument("--manifest", type=Path, help="JSON file with a targets array")
    targets.add_argument("--target", action="append", metavar="REPO::LOCK::FIND_LINKS::BASE::CANDIDATE")
    batch_p.add_argument("--max-workers", type=int, default=4, help="worker count, capped at four")
    batch_p.add_argument("--cache-dir", type=Path)
    batch_p.add_argument("--format", choices=("brief", "md", "json"), default="brief")
    batch_p.add_argument("--json", action="store_true")
    batch_p.add_argument("--out", type=Path)
    batch_p.add_argument("--force", action="store_true")
    batch_p.set_defaults(func=_run_pro)

    advanced = []
    for name in ("explore-removals", "trace-removal"):
        command = add_command(sub, name)
        advanced.append(command)
        command.add_argument("--repo", type=Path, required=True)
        command.add_argument("--lock", type=Path, required=True)
        command.add_argument("--find-links", type=Path, action="append", required=True)
        command.add_argument("--remove-set", required=name == "explore-removals")
        command.add_argument("--version", required=True)
        command.add_argument("--environment", required=True)
        command.add_argument("--property", required=True)
        command.add_argument("--snapshot-ref")
        command.add_argument("--cache-dir", type=Path)
        command.add_argument("--out", type=Path)
        command.add_argument("--force", action="store_true")
        command.add_argument("--json", action="store_true")
        command.set_defaults(func=_run_pro)
        if name == "explore-removals":
            command.add_argument("--algorithm", choices=("ddmin", "frontier"), required=True)
            command.add_argument("--budget", type=int, required=True)
        else:
            command.add_argument("--without-ref")
            command.add_argument("--code-ref", required=True)
            command.add_argument("--region-sha256")
    draft_removal = add_command(sub, "draft-removal")
    draft_removal.add_argument("--repo", type=Path, required=True)
    source = draft_removal.add_mutually_exclusive_group(required=True)
    source.add_argument("--code-ref")
    source.add_argument("--scan-report", type=Path)
    draft_removal.add_argument("--candidate-id")
    draft_removal.add_argument("--out", type=Path)
    draft_removal.add_argument("--force", action="store_true")
    draft_removal.add_argument("--json", action="store_true")
    draft_removal.set_defaults(func=_run_pro)
    boundary = add_command(sub, "suggest-boundaries")
    boundary.add_argument("--field", required=True)
    boundary.add_argument("--boundary", required=True)
    boundary.add_argument("--step", required=True)
    boundary.add_argument("--json", action="store_true")
    boundary.set_defaults(func=_run_pro)

    doctor_p = add_command(sub, "doctor")
    doctor_p.add_argument("--json", action="store_true")
    doctor_p.set_defaults(func=cmd_doctor)

    fixture_p = add_command(sub, "check-fixture")
    fixture_p.add_argument("--fixture", type=Path, required=True)
    fixture_p.add_argument("--entrypoint", default="observe")
    fixture_p.add_argument("--mode", choices=("exact_match", "predicate", "equal_observation"), required=True)
    fixture_p.add_argument("--repo", type=Path)
    fixture_p.add_argument("--dry-run", action="store_true")
    fixture_p.add_argument("--inputs-json", default="{}")
    fixture_p.add_argument("--json", action="store_true")
    fixture_p.set_defaults(func=cmd_check_fixture)

    for command in (cmp_p, del_p, bis_p, doctor_p, ref_p, *advanced):
        command.add_argument("--python", help="selected Python executable (default: current Python)")
        command.add_argument("--node", help="selected Node executable (default: node on PATH)")
    for command in (cmp_p, del_p, bis_p, batch_p, *advanced):
        command.add_argument("--sandbox", choices=("auto", "local", "bwrap"), default="local", action=_SandboxAction,
                             help="fixture isolation (default: local; bwrap and auto require Enterprise)")
    for command in (cmp_p, del_p, bis_p, ver_p, val_p, draft_p, ref_p):
        command.add_argument("--fixtures-dir", type=Path, help="read pinned fixtures from this directory if absent in --repo")

    add_evidence_commands(sub, edition, configure=configure_evidence)
    return parser


def run(argv: list[str], edition: str) -> int:
    try:
        # Account for argparse finding a subcommand even after an unknown option.
        args = build_parser(edition, configure_evidence=any(arg in _ENTERPRISE_COMMANDS for arg in argv)).parse_args(argv)
        return args.func(args)
    except SystemExit as exc:
        return 0 if exc.code == 0 else EXIT_ERROR
    except (KeelpinError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR
