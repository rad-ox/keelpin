"""Keelpin lockfile schema, validation, hashing, Git snapshots, and manifest parsers."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path
from typing import Any

if __package__:
    from . import keelpin_runtime as runtime
    from .keelpin import _import_sibling
else:
    import keelpin_runtime as runtime
    from keelpin import _import_sibling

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
CRATE_RE = re.compile(r"^[^/\\]+\.(?:crate|tgz|tar\.gz)$")
CLI_BINARY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CARGO_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
NPM_NAME_RE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
SEMVER_PRERELEASE_ID = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
NPM_VERSION_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    rf"(?:-{SEMVER_PRERELEASE_ID}(?:\.{SEMVER_PRERELEASE_ID})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)
NPM_DEPENDENCY_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
CARGO_DEPENDENCY_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
SUPPORTED_ECOSYSTEMS = ("python", "node", "cargo", "cli")
ECOSYSTEM_PACKAGE_MANAGERS = {
    "python": "pip",
    "node": "npm",
    "cargo": "cargo",
    "cli": "cli",
}
NODE_ISOLATION_MODE = "npm_isolated_env_js_guard"
NODE_NETWORK_MODE = "blocked_javascript_level"
CARGO_ISOLATION_MODE = "cargo_offline_vendor_guard"
CARGO_NETWORK_MODE = "blocked_in_runner_not_os_sandbox"
CLI_ISOLATION_MODE = "cli_isolated_env_guard"
CLI_NETWORK_MODE = "blocked_in_runner_not_os_sandbox"
BWRAP_MODES = ("bwrap_os_sandbox_unshare_net", "blocked_os_network_namespace")
BWRAP_LIMIT = (
    "Fixture execution uses a bubblewrap OS network namespace with a read-only host filesystem "
    "and writable disposable scratch. Run only trusted fixtures; this is not a general-purpose security boundary."
)
NODE_ISOLATION_LIMIT = (
    "Isolation uses a disposable npm installation, scrubbed environment variables, and a JavaScript-level "
    "network/DNS guard for trusted consumer fixtures; it is not an OS security sandbox for untrusted code."
)
CARGO_ISOLATION_LIMIT = (
    "Isolation uses a disposable offline Cargo vendor directory, scrubbed environment variables, and a runner-level "
    "socket/DNS guard for trusted consumer fixtures; it is not an OS security sandbox for untrusted code."
)
CLI_ISOLATION_LIMIT = (
    "Isolation uses a disposable binary staging directory, scrubbed environment variables, and a runner-level "
    "socket/DNS guard for trusted consumer fixtures; it is not an OS security sandbox for untrusted code."
)
CLI_UNPINNED_SHA_LIMIT = (
    "One or more CLI binary artifacts omitted an explicit expected SHA-256 pin; runtime SHA-256 digests were recorded "
    "as observed evidence without prior lockfile hash anchoring."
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
CARGO_LOCK_FILENAMES = {"Cargo.lock"}
CLI_LOCK_FILENAMES = {"tools.lock.json", ".tool-versions", "toolchain.toml"}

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


def _runtime_limitations(
    ecosystem: str, *, delete: bool = False, bwrap: bool = False, unpinned_cli_sha: bool = False,
) -> list[str]:
    limits = list(DELETE_LIMITATIONS if delete else DEFAULT_LIMITATIONS)
    if bwrap:
        limits[1] = BWRAP_LIMIT
    elif ecosystem == "node":
        limits[1] = NODE_ISOLATION_LIMIT
    elif ecosystem == "cargo":
        limits[1] = CARGO_ISOLATION_LIMIT
    elif ecosystem == "cli":
        limits[1] = CLI_ISOLATION_LIMIT
    if unpinned_cli_sha:
        limits.append(CLI_UNPINNED_SHA_LIMIT)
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


def parse_cargo_requires_clauses(spec: str) -> list[tuple[str, tuple[int, ...], bool]]:
    if isinstance(spec, str) and spec.strip() == "any":
        return []
    return parse_node_requires_clauses(spec)


def cargo_satisfies_requires(current: str | None, spec: str) -> bool:
    if isinstance(spec, str) and spec.strip() == "any":
        return True
    if not isinstance(current, str):
        return False
    return node_satisfies_requires(current, spec)


def parse_cli_requires_clauses(spec: str) -> list[tuple[str, tuple[int, ...], bool]]:
    if isinstance(spec, str) and spec.strip() == "any":
        return []
    return parse_python_requires_clauses(spec)


def cli_satisfies_requires(current: tuple[int, int, int], spec: str) -> bool:
    if isinstance(spec, str) and spec.strip() == "any":
        return True
    return python_satisfies_requires(current, spec)


def _ecosystem_rules(ecosystem: str) -> dict[str, Any]:
    if ecosystem == "node":
        return {
            "manager": "npm",
            "requires_key": "node_requires",
            "parse_requires": parse_node_requires_clauses,
            "name_re": NPM_NAME_RE,
            "version_re": NPM_VERSION_RE,
            "artifact_re": TARBALL_RE,
            "extension": ".tgz",
            "optional_sha256": False,
        }
    if ecosystem == "cargo":
        return {
            "manager": "cargo",
            "requires_key": "cargo_requires",
            "parse_requires": parse_cargo_requires_clauses,
            "name_re": CARGO_NAME_RE,
            "version_re": NPM_VERSION_RE,
            "artifact_re": CRATE_RE,
            "extension": ".crate/.tgz/.tar.gz",
            "optional_sha256": False,
        }
    if ecosystem == "cli":
        return {
            "manager": "cli",
            "requires_key": "cli_requires",
            "parse_requires": parse_cli_requires_clauses,
            "name_re": DEP_NAME_RE,
            "version_re": VERSION_RE,
            "artifact_re": CLI_BINARY_RE,
            "extension": "binary basename",
            "optional_sha256": True,
        }
    return {
        "manager": "pip",
        "requires_key": "python_requires",
        "parse_requires": parse_python_requires_clauses,
        "name_re": DEP_NAME_RE,
        "version_re": VERSION_RE,
        "artifact_re": WHEEL_RE,
        "extension": ".whl",
        "optional_sha256": False,
    }


def _validate_named_artifact(
    obj: Any, prefix: str, errors: list[str], *, require_env: bool, env_ids: set[str],
    node: bool = False, ecosystem: str | None = None,
) -> None:
    eco = ecosystem or ("node" if node else "python")
    rules = _ecosystem_rules(eco)
    req = {"name", "version", "filename"} | ({"environment"} if require_env else set())
    if not rules["optional_sha256"]:
        req |= {"sha256"}
    optional = ({"install_path"} if eco == "node" else set()) | ({"sha256"} if rules["optional_sha256"] else set())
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
    if not isinstance(obj["name"], str) or not rules["name_re"].fullmatch(obj["name"]):
        errors.append(f"{prefix}.name invalid: {obj['name']!r}")
    if not isinstance(obj["version"], str) or not rules["version_re"].fullmatch(obj["version"]):
        errors.append(f"{prefix}.version invalid: {obj['version']!r}")
    if not isinstance(obj["filename"], str) or not rules["artifact_re"].fullmatch(obj["filename"]):
        errors.append(f"{prefix}.filename must be a basename {rules['extension']} file: {obj['filename']!r}")
    sha = obj.get("sha256")
    if sha is None:
        if not rules["optional_sha256"]:
            errors.append(f"{prefix}.sha256 invalid digest: None")
    elif not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        errors.append(f"{prefix}.sha256 invalid digest: {sha!r}")


def _artifact_location(item: dict[str, Any], node: bool = False, *, ecosystem: str | None = None) -> str:
    eco = ecosystem or ("node" if node else "python")
    name = item["name"]
    if eco == "node":
        path = item.get("install_path")
        return path if isinstance(path, str) else f"node_modules/{name}"
    if eco == "cargo":
        return name.replace("-", "_").lower()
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
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        errors.append(
            f"unsupported ecosystem: {ecosystem!r} (expected one of {', '.join(SUPPORTED_ECOSYSTEMS)})"
        )
    eco = ecosystem if ecosystem in SUPPORTED_ECOSYSTEMS else "python"
    node = eco == "node"
    cargo = eco == "cargo"
    cli_eco = eco == "cli"
    rules = _ecosystem_rules(eco)
    manager = rules["manager"]
    runtime_requires = rules["requires_key"]
    name_re = rules["name_re"]
    version_re = rules["version_re"]
    artifact_re = rules["artifact_re"]
    extension = rules["extension"]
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
            target_norm_dep = _artifact_location(dep, ecosystem=eco)
        if not is_safe_relative_path(dep.get("manifest", "")):
            errors.append(f"invalid dependency.manifest relative path: {dep.get('manifest')!r}")
        elif node and Path(dep["manifest"]).name != "package.json":
            errors.append("dependency.manifest must identify package.json for node/npm")
        elif cargo and Path(dep["manifest"]).name != "Cargo.toml":
            errors.append("dependency.manifest must identify Cargo.toml for cargo")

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
            allowed = req | {"env_vars", "base_artifacts"} | ({"base_requirements"} if eco == "python" else set())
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
                rules["parse_requires"](env[runtime_requires])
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
                        _validate_named_artifact(item, bp, errors, require_env=False, env_ids=env_ids, ecosystem=eco)
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            norm_n = _artifact_location(item, ecosystem=eco)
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
                req_art = {"environment", "filename"} if cli_eco else {"environment", "filename", "sha256"}
                allowed_art = {"environment", "filename", "sha256"}
                if not isinstance(art, dict) or not req_art <= set(art.keys()) <= allowed_art:
                    errors.append(f"{ap} must contain {', '.join(sorted(req_art))}" + (" (and optional 'sha256')" if cli_eco else ""))
                    continue
                if not isinstance(art["environment"], str) or art["environment"] not in env_ids:
                    errors.append(f"{ap}.environment unknown: {art['environment']!r}")
                elif art["environment"] in seen_art_envs:
                    errors.append(f"{ap}: duplicate artifact for environment {art['environment']!r}")
                else:
                    seen_art_envs.add(art["environment"])
                if not isinstance(art["filename"], str) or not artifact_re.fullmatch(art["filename"]):
                    errors.append(f"{ap}.filename must be a basename {extension} file: {art['filename']!r}")
                sha_val = art.get("sha256")
                if sha_val is None:
                    if not cli_eco:
                        errors.append(f"{ap}.sha256 invalid digest: None")
                elif not isinstance(sha_val, str) or not SHA256_RE.fullmatch(sha_val):
                    errors.append(f"{ap}.sha256 invalid digest: {sha_val!r}")
            if "dependencies" in pv:
                deps_list = pv["dependencies"]
                if not isinstance(deps_list, list):
                    errors.append(f"{prefix}.dependencies must be an array")
                else:
                    seen_dep_keys: set[tuple[str, str]] = set()
                    for didx, ditem in enumerate(deps_list):
                        dp = f"{prefix}.dependencies[{didx}]"
                        _validate_named_artifact(ditem, dp, errors, require_env=True, env_ids=env_ids, ecosystem=eco)
                        if isinstance(ditem, dict) and isinstance(ditem.get("name"), str) and isinstance(ditem.get("environment"), str):
                            norm_n = _artifact_location(ditem, ecosystem=eco)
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


def parse_exact_requirements_version(req_path: Path, dep_name: str) -> str | None:
    """Extract an exact ==<version> pin for dep_name from a requirements*.txt/.lock file."""
    if not req_path.is_file():
        return None
    target = normalize_pep503(dep_name)
    versions: set[str] = set()
    parts: list[str] = []
    for raw in req_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip()
        if not line:
            continue
        parts.append(line.removesuffix("\\").rstrip())
        if line.endswith("\\"):
            continue
        joined = " ".join(parts)
        parts.clear()
        head = joined.split("--hash=", 1)[0].split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+_-]+)\s*$", head)
        if m and normalize_pep503(m.group(1)) == target:
            versions.add(m.group(2))
    return next(iter(versions)) if len(versions) == 1 else None


def _is_requirements_lock_rel(rel_p: str, manifest_parent: Path) -> bool:
    p = Path(rel_p)
    return (
        p.parent == manifest_parent
        and re.fullmatch(r"requirements(?:[._-][A-Za-z0-9._-]+)?\.(?:txt|lock)", p.name, re.I) is not None
    )


def _parse_python_lock_version(lock_path: Path, dep_name: str) -> str | None:
    if not lock_path.is_file():
        return None
    name_low = lock_path.name.lower()
    if re.fullmatch(r"requirements(?:[._-][A-Za-z0-9._-]+)?\.(?:txt|lock)", name_low):
        return parse_exact_requirements_version(lock_path, dep_name)
    if name_low in {"uv.lock", "poetry.lock"}:
        try:
            data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return None
        target = normalize_pep503(dep_name)
        versions = {
            pkg["version"]
            for pkg in data.get("package", [])
            if isinstance(pkg, dict)
            and isinstance(pkg.get("name"), str)
            and isinstance(pkg.get("version"), str)
            and normalize_pep503(pkg["name"]) == target
        }
        return next(iter(versions)) if len(versions) == 1 else None
    return None


def _parse_npm_lock_version(lock_path: Path, dep_name: str) -> str | None:
    if not lock_path.is_file():
        return None
    try:
        data = load_strict_json(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeelpinError):
        return None
    if not isinstance(data, dict):
        return None
    packages = data.get("packages")
    if isinstance(packages, dict):
        entry = packages.get(f"node_modules/{dep_name}")
        if isinstance(entry, dict) and isinstance(entry.get("version"), str) and NPM_VERSION_RE.fullmatch(entry["version"]):
            return entry["version"]
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        entry = dependencies.get(dep_name)
        if isinstance(entry, dict) and isinstance(entry.get("version"), str) and NPM_VERSION_RE.fullmatch(entry["version"]):
            return entry["version"]
    return None


def _parse_cargo_lock_version(lock_path: Path, dep_name: str) -> str | None:
    if not lock_path.is_file():
        return None
    try:
        versions = _import_sibling("keelpin_native_locks").parse_cargo_lock_versions(lock_path, dep_name)
    except (OSError, ValueError):
        return None
    return versions[0] if len(versions) == 1 else None


def parse_exact_cargo_dependency_version(cargo_toml_path: Path, dep_name: str) -> str | None:
    """Extract an exact =x.y.z pin for dep_name from Cargo.toml."""
    if not cargo_toml_path.is_file():
        return None
    try:
        data = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    target_norm = dep_name.replace("-", "_").lower()
    pins: set[str] = set()

    def _collect(table: Any) -> None:
        if not isinstance(table, dict):
            return
        for key, spec in table.items():
            if not isinstance(key, str):
                continue
            pkg_name = spec.get("package", key) if isinstance(spec, dict) else key
            if not isinstance(pkg_name, str) or pkg_name.replace("-", "_").lower() != target_norm:
                continue
            raw_ver = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
            if isinstance(raw_ver, str):
                m = re.fullmatch(r"=\s*([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)", raw_ver.strip())
                if m and NPM_VERSION_RE.fullmatch(m[1]):
                    pins.add(m[1])

    for section in CARGO_DEPENDENCY_SECTIONS:
        _collect(data.get(section))
    ws = data.get("workspace")
    if isinstance(ws, dict):
        _collect(ws.get("dependencies"))
    return next(iter(pins)) if len(pins) == 1 else None


def check_cargo_toml_target_only_change(base_path: Path, cand_path: Path, dep_name: str) -> list[str]:
    """Return non-target change descriptors if Cargo.toml changed beyond dep_name's version requirement."""
    if not base_path.is_file() or not cand_path.is_file():
        return [f"{base_path.name}:missing_on_one_side"]
    try:
        base_data = tomllib.loads(base_path.read_text(encoding="utf-8"))
        cand_data = tomllib.loads(cand_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{base_path.name}:toml_parse_error:{exc}"]

    target_norm = dep_name.replace("-", "_").lower()

    def _strip(doc: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(doc)

        def _norm_table(table: Any) -> None:
            if not isinstance(table, dict):
                return
            for key, spec in list(table.items()):
                pkg_name = spec.get("package", key) if isinstance(spec, dict) else key
                if isinstance(pkg_name, str) and pkg_name.replace("-", "_").lower() == target_norm:
                    if isinstance(spec, str):
                        table[key] = "<KEELPIN_TARGET_PIN>"
                    elif isinstance(spec, dict) and "version" in spec:
                        spec["version"] = "<KEELPIN_TARGET_PIN>"

        for section in CARGO_DEPENDENCY_SECTIONS:
            _norm_table(out.get(section))
        ws = out.get("workspace")
        if isinstance(ws, dict):
            _norm_table(ws.get("dependencies"))
        return out

    norm_base, norm_cand = _strip(base_data), _strip(cand_data)
    if norm_base == norm_cand:
        return []
    diffs = [
        f"{base_path.name}:non_target_change:{key}"
        for key in sorted(set(norm_base) | set(norm_cand))
        if norm_base.get(key) != norm_cand.get(key)
    ]
    return diffs or [f"{base_path.name}:non_target_change"]


def parse_exact_cli_dependency_version(manifest_path: Path, dep_name: str) -> str | None:
    """Extract an exact tool version pin from .tool-versions, JSON, or TOML toolchain manifests."""
    if not manifest_path.is_file():
        return None
    suffix = manifest_path.suffix.lower()
    if suffix == ".json":
        try:
            data = load_strict_json(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, KeelpinError):
            return None
        if not isinstance(data, dict):
            return None
        table = data.get("tools") if isinstance(data.get("tools"), dict) else data
        val = table.get(dep_name)
        if isinstance(val, dict):
            val = val.get("version")
        return val if isinstance(val, str) and VERSION_RE.fullmatch(val) else None
    if suffix == ".toml":
        try:
            data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return None
        table = data.get("tools") if isinstance(data.get("tools"), dict) else data
        val = table.get(dep_name)
        if isinstance(val, dict):
            val = val.get("version")
        return val if isinstance(val, str) and VERSION_RE.fullmatch(val) else None
    pins: set[str] = set()
    for raw in manifest_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] == dep_name and VERSION_RE.fullmatch(parts[1]):
            pins.add(parts[1])
    return next(iter(pins)) if len(pins) == 1 else None


def check_cli_manifest_target_only_change(base_path: Path, cand_path: Path, dep_name: str) -> list[str]:
    """Verify a CLI toolchain manifest changed only the target tool's version pin."""
    if not base_path.is_file() or not cand_path.is_file():
        return [f"{base_path.name}:missing_on_one_side"]
    suffix = base_path.suffix.lower()
    if suffix == ".json":
        try:
            base_doc = load_strict_json(base_path.read_text(encoding="utf-8"))
            cand_doc = load_strict_json(cand_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, KeelpinError) as exc:
            return [f"{base_path.name}:json_parse_error:{exc}"]

        def _strip_json(doc: Any) -> Any:
            out = copy.deepcopy(doc)
            if isinstance(out, dict):
                tbl = out.get("tools") if isinstance(out.get("tools"), dict) else out
                if dep_name in tbl:
                    if isinstance(tbl[dep_name], dict) and "version" in tbl[dep_name]:
                        tbl[dep_name]["version"] = "<KEELPIN_TARGET_PIN>"
                    elif isinstance(tbl[dep_name], str):
                        tbl[dep_name] = "<KEELPIN_TARGET_PIN>"
            return out

        return [] if canonical_json(_strip_json(base_doc)) == canonical_json(_strip_json(cand_doc)) else [
            f"{base_path.name}:non_target_change"
        ]
    if suffix == ".toml":
        try:
            base_doc = tomllib.loads(base_path.read_text(encoding="utf-8"))
            cand_doc = tomllib.loads(cand_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            return [f"{base_path.name}:toml_parse_error:{exc}"]

        def _strip_toml(doc: dict[str, Any]) -> dict[str, Any]:
            out = copy.deepcopy(doc)
            tbl = out.get("tools") if isinstance(out.get("tools"), dict) else out
            if dep_name in tbl:
                if isinstance(tbl[dep_name], dict) and "version" in tbl[dep_name]:
                    tbl[dep_name]["version"] = "<KEELPIN_TARGET_PIN>"
                elif isinstance(tbl[dep_name], str):
                    tbl[dep_name] = "<KEELPIN_TARGET_PIN>"
            return out

        return [] if _strip_toml(base_doc) == _strip_toml(cand_doc) else [f"{base_path.name}:non_target_change"]

    def _strip_lines(path: Path) -> list[str]:
        normalized: list[str] = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0] == dep_name:
                normalized.append(f"{dep_name} <KEELPIN_TARGET_PIN>")
            else:
                normalized.append(" ".join(parts))
        return normalized

    return [] if _strip_lines(base_path) == _strip_lines(cand_path) else [f"{base_path.name}:non_target_change"]


def parse_exact_dependency_version_from_snapshot(
    export_root: Path,
    manifest_rel: str,
    dep_name: str,
    *,
    node: bool = False,
    ecosystem: str | None = None,
    changed_paths: list[str] | None = None,
) -> tuple[str | None, str | None]:
    """Resolve an exact dependency version from the declared manifest or sibling native lockfiles."""
    eco = ecosystem or ("node" if node else "python")
    manifest_path = export_root / manifest_rel
    if eco == "cargo":
        ver = parse_exact_cargo_dependency_version(manifest_path, dep_name)
        if ver:
            return ver, manifest_rel
        manifest_parent = Path(manifest_rel).parent
        cargo_lock_rel = (manifest_parent / "Cargo.lock").as_posix() if str(manifest_parent) != "." else "Cargo.lock"
        ver = _parse_cargo_lock_version(export_root / cargo_lock_rel, dep_name)
        if ver:
            return ver, cargo_lock_rel
        return None, None
    if eco == "cli":
        ver = parse_exact_cli_dependency_version(manifest_path, dep_name)
        if ver:
            return ver, manifest_rel
        manifest_parent = Path(manifest_rel).parent
        for name in ("tools.lock.json", ".tool-versions", "toolchain.toml"):
            rel = (manifest_parent / name).as_posix() if str(manifest_parent) != "." else name
            ver = parse_exact_cli_dependency_version(export_root / rel, dep_name)
            if ver:
                return ver, rel
        return None, None
    if eco == "node":
        ver = parse_exact_node_dependency_version(manifest_path, dep_name)
        if ver:
            return ver, manifest_rel
    else:
        if Path(manifest_rel).name.lower() == "pyproject.toml":
            ver = parse_exact_dependency_version(manifest_path, dep_name)
            if ver:
                return ver, manifest_rel
        elif _is_requirements_lock_rel(manifest_rel, Path(manifest_rel).parent):
            ver = parse_exact_requirements_version(manifest_path, dep_name)
            if ver:
                return ver, manifest_rel

    manifest_parent = Path(manifest_rel).parent
    default_names = (
        ("package-lock.json", "npm-shrinkwrap.json")
        if eco == "node"
        else ("uv.lock", "poetry.lock", "requirements.lock", "requirements-lock.txt", "requirements.txt")
    )
    candidate_rels: list[str] = []
    for rel in changed_paths or []:
        if eco == "node" and Path(rel).parent == manifest_parent and Path(rel).name in NPM_LOCK_FILENAMES:
            candidate_rels.append(rel)
        elif eco == "python" and (
            (Path(rel).parent == manifest_parent and Path(rel).name.lower() in NATIVE_LOCK_FILENAMES)
            or _is_requirements_lock_rel(rel, manifest_parent)
        ):
            candidate_rels.append(rel)
    for name in default_names:
        rel = (manifest_parent / name).as_posix() if str(manifest_parent) != "." else name
        if rel not in candidate_rels:
            candidate_rels.append(rel)

    for rel in candidate_rels:
        lock_file = export_root / rel
        ver = _parse_npm_lock_version(lock_file, dep_name) if eco == "node" else _parse_python_lock_version(lock_file, dep_name)
        if ver:
            return ver, rel
    return None, None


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

def find_artifact_path(find_links: list[Path], filename: str) -> Path | None:
    for root in find_links:
        candidate = root / filename
        if candidate.is_file():
            return candidate
    return None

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
        ("target", dep, version, target["filename"], target.get("sha256"), ""),
        *(("transitive", a["name"], a["version"], a["filename"], a.get("sha256"), a.get("install_path", ""))
          for a in pin.get("dependencies", []) if a["environment"] == env_id),
        *(("base_env", a["name"], a["version"], a["filename"], a.get("sha256"), a.get("install_path", ""))
          for a in environment.get("base_artifacts", [])),
    ]


def _artifact_record(
    role: str, pkg: str, ver: str, env: str, filename: str | None, expected: str | None,
    location: str, find_links: list[Path], *, optional_sha256: bool = False, **fields: Any,
) -> dict[str, Any]:
    path = find_artifact_path(find_links, filename) if filename else None
    try:
        actual = sha256_file(path) if path else None
    except OSError:
        actual = None
    verified = (
        actual is not None and (expected is None or actual == expected)
        if optional_sha256
        else (expected is not None and actual == expected)
    )
    return {
        **fields, "role": role, "package": pkg, "version": ver, "environment": env,
        "filename": filename, "expected_sha256": expected, "actual_sha256": actual,
        "verified": verified,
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
