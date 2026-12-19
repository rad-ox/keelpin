"""Keelpin runtime inspection, isolated environment preparation, fixture runners, and classification."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterable

if __package__:
    from . import keelpin_runtime as runtime
    from .keelpin import _import_sibling
    from .keelpin_lock import (
        KeelpinError,
        NPM_VERSION_RE,
        SENSITIVE_ENV_SUBSTRINGS,
        _read_package_json,
        canonical_json,
        find_artifact_path,
        is_safe_relative_path,
        load_strict_json,
        run_git,
        sanitize_message,
        sha256_bytes,
        sha256_file,
    )
else:
    import keelpin_runtime as runtime
    from keelpin import _import_sibling
    from keelpin_lock import (
        KeelpinError,
        NPM_VERSION_RE,
        SENSITIVE_ENV_SUBSTRINGS,
        _read_package_json,
        canonical_json,
        find_artifact_path,
        is_safe_relative_path,
        load_strict_json,
        run_git,
        sanitize_message,
        sha256_bytes,
        sha256_file,
    )

def _inspect_runtime(args: argparse.Namespace, node_or_ecosystem: bool | str) -> dict[str, Any]:
    if (inspected := getattr(args, "_runtime_info", None)) is not None:
        return inspected
    eco = ("node" if node_or_ecosystem else "python") if isinstance(node_or_ecosystem, bool) else node_or_ecosystem
    try:
        if eco == "node":
            return runtime.inspect_node_runtime(getattr(args, "node", None))
        if eco == "cargo":
            return runtime.inspect_cargo_runtime(getattr(args, "cargo", None))
        if eco == "cli":
            return runtime.inspect_cli_runtime()
        info = runtime.inspect_python_runtime(getattr(args, "python", None))
        if info["version_tuple"] < (3, 11):
            raise ValueError("Python 3.11 or newer is required")
        return info
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise KeelpinError(f"cannot inspect selected {eco} runtime: {exc}") from exc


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


def prepare_isolated_cargo_env(
    *,
    env_dir: Path,
    artifacts: list[tuple[str, str, str, str | None, str]],
    find_links: list[Path],
    runtime_info: dict[str, Any],
    cache_dir: Path | None,
) -> tuple[bool, Path | None, str | None, bool]:
    """Verify and unpack offline .crate archives into a disposable Cargo vendor environment."""
    scratch = env_dir.parent
    cached = None
    if cache_dir is not None:
        payload = ["verified-cargo-vendor/1", runtime_info.get("cargo_version"), sorted(artifacts)]
        key = sha256_bytes(canonical_json(payload).encode()).split(":")[1]
        cached = cache_dir / f"cargo_{key}"
        if (cached / ".keelpin-ready").is_file() and (cached / "metadata.json").is_file():
            return True, cached, None, True

    try:
        native = _import_sibling("keelpin_native_locks")
        vendor_dir = env_dir / "vendor"
        vendor_dir.mkdir(parents=True, exist_ok=True)
        crates_meta: list[dict[str, Any]] = []
        target_dir_rel: str | None = None
        for idx, (pkg, ver, filename, expected_sha, _location) in enumerate(artifacts):
            source = find_artifact_path(find_links, filename)
            if source is None:
                raise KeelpinError(f"cargo crate artifact disappeared: {filename}")
            if not expected_sha:
                raise KeelpinError(f"cargo crate {filename} requires an expected SHA-256 digest")
            extracted = native.extract_verified_crate(source, expected_sha, vendor_dir)
            checksum_path = extracted / ".cargo-checksum.json"
            if not checksum_path.exists():
                checksum_path.write_text(json.dumps({"files": {}}, sort_keys=True) + "\n", encoding="utf-8")
            rel = extracted.relative_to(env_dir).as_posix()
            if idx == 0:
                target_dir_rel = rel
            crates_meta.append({
                "name": pkg, "version": ver, "filename": filename,
                "sha256": expected_sha, "relative_dir": rel,
            })

        cargo_cfg_dir = env_dir / ".cargo"
        cargo_cfg_dir.mkdir(parents=True, exist_ok=True)
        vendor_toml = str(vendor_dir.resolve()).replace("\\", "\\\\").replace('"', '\\"')
        (cargo_cfg_dir / "config.toml").write_text(
            "[net]\noffline = true\n\n"
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n"
            f"[source.vendored-sources]\ndirectory = \"{vendor_toml}\"\n",
            encoding="utf-8",
        )
        target_pkg, target_ver = artifacts[0][0], artifacts[0][1]
        (env_dir / "metadata.json").write_text(
            canonical_json({
                "target_name": target_pkg,
                "target_version": target_ver,
                "target_relative_dir": target_dir_rel,
                "crates": crates_meta,
            }) + "\n",
            encoding="utf-8",
        )
        if cached is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (env_dir / ".keelpin-ready").touch()
            try:
                env_dir.rename(cached)
                vendor_cached = str((cached / "vendor").resolve()).replace("\\", "\\\\").replace('"', '\\"')
                (cached / ".cargo" / "config.toml").write_text(
                    "[net]\noffline = true\n\n"
                    "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n"
                    f"[source.vendored-sources]\ndirectory = \"{vendor_cached}\"\n",
                    encoding="utf-8",
                )
                return True, cached, None, False
            except OSError:
                if (cached / ".keelpin-ready").is_file() and (cached / "metadata.json").is_file():
                    return True, cached, None, True
        return True, env_dir, None, False
    except (OSError, ValueError, KeyError, TypeError, KeelpinError) as exc:
        return False, None, sanitize_message(str(exc), [scratch]), False


def run_cargo_fixture_once(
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
    python_exe: str = sys.executable,
    readonly_stage: bool = False,
) -> dict[str, Any]:
    """Run a trusted offline Cargo consumer fixture with vendored crate metadata and scrubbed env."""
    meta = load_strict_json((vpy / "metadata.json").read_text(encoding="utf-8"))
    run_dir = Path(tempfile.mkdtemp(prefix="cargo_run_", dir=scratch_root))
    cargo_home = run_dir / "cargo_home"
    cargo_target = run_dir / "cargo_target"
    cargo_home.mkdir(parents=True, exist_ok=True)
    cargo_target.mkdir(parents=True, exist_ok=True)
    target_path = (vpy / meta["target_relative_dir"]).resolve() if meta.get("target_relative_dir") else vpy / "vendor"
    cargo_env = {
        **(env_vars or {}),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(cargo_target),
        "KEELPIN_CARGO_VENDOR_DIR": str((vpy / "vendor").resolve()),
        "KEELPIN_CARGO_CONFIG": str((vpy / ".cargo" / "config.toml").resolve()),
        "KEELPIN_CARGO_TARGET_NAME": str(meta["target_name"]),
        "KEELPIN_CARGO_TARGET_VERSION": str(meta["target_version"]),
        "KEELPIN_CARGO_TARGET_PATH": str(target_path),
        "KEELPIN_CARGO_METADATA": str((vpy / "metadata.json").resolve()),
    }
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
    env = build_scrubbed_env(run_dir, extra_env=cargo_env)
    try:
        command = [python_exe, "-I", "-B", str(runner_script), str(cfg_path)]
        if readonly_stage and sandbox and sandbox["available"]:
            command = runtime.wrap_with_sandbox(
                command, sandbox_mode="bwrap", rw_dirs=[run_dir],
                ro_dirs=[consumer_root, vpy, runner_script], cwd=consumer_root, probe=sandbox,
            )[0]
        elif sandbox and sandbox["available"]:
            ro = [vpy] if not vpy.is_relative_to(scratch_root) else []
            command = runtime.wrap_with_sandbox(
                command, sandbox_mode="bwrap", rw_dirs=[scratch_root], ro_dirs=ro, cwd=consumer_root, probe=sandbox,
            )[0]
        proc = subprocess.run(
            command, capture_output=True, text=True, env=env, timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error_kind": "timeout", "detail": f"fixture exceeded {timeout_seconds}s timeout"}
    except runtime.RuntimeSandboxError as exc:
        raise KeelpinError(f"cannot configure bwrap sandbox: {exc}") from exc
    return _read_fixture_result(proc, [scratch_root, consumer_root, vpy])


def prepare_isolated_cli_env(
    *,
    env_dir: Path,
    artifacts: list[tuple[str, str, str, str | None, str]],
    find_links: list[Path],
    runtime_info: dict[str, Any],
    cache_dir: Path | None,
) -> tuple[bool, Path | None, str | None, bool]:
    """Stage pinned CLI binary artifacts into a clean disposable bin directory with optional SHA-256 check."""
    scratch = env_dir.parent
    try:
        resolved_entries: list[tuple[str, str, str, Path, str]] = []
        for idx, (pkg, ver, filename, expected_sha, _location) in enumerate(artifacts):
            source = find_artifact_path(find_links, filename)
            if source is None:
                raise KeelpinError(f"pinned CLI binary missing: {filename}")
            if source.is_symlink() or not source.is_file():
                raise KeelpinError(f"pinned CLI binary must be a regular file: {filename}")
            actual_sha = sha256_file(source)
            if expected_sha is not None and actual_sha != expected_sha:
                raise KeelpinError(f"pinned CLI binary SHA-256 mismatch: {filename}")
            if idx == 0 and os.name != "nt" and not os.access(source, os.X_OK):
                raise KeelpinError(f"pinned CLI binary is not executable: {filename}")
            resolved_entries.append((pkg, ver, filename, source, actual_sha))

        cached = None
        if cache_dir is not None:
            cache_spec = [
                "verified-cli-bin/1",
                runtime_info.get("platform"),
                [(pkg, ver, fn, actual) for pkg, ver, fn, _, actual in resolved_entries],
            ]
            key = sha256_bytes(canonical_json(cache_spec).encode()).split(":")[1]
            cached = cache_dir / f"cli_{key}"
            if (cached / ".keelpin-ready").is_file() and (cached / "metadata.json").is_file():
                return True, cached, None, True

        bin_dir = env_dir / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        target_bin_name: str | None = None
        staged_files: list[dict[str, str]] = []
        for idx, (pkg, ver, filename, source, actual_sha) in enumerate(resolved_entries):
            dest = bin_dir / filename
            shutil.copy2(source, dest)
            if idx == 0:
                target_bin_name = filename
                alias = bin_dir / pkg
                if alias != dest and not alias.exists():
                    shutil.copy2(source, alias)
            staged_files.append({"name": pkg, "version": ver, "filename": filename, "sha256": actual_sha})

        assert target_bin_name is not None
        (env_dir / "metadata.json").write_text(
            canonical_json({
                "tool": resolved_entries[0][0],
                "version": resolved_entries[0][1],
                "binary_filename": target_bin_name,
                "staged": staged_files,
            }) + "\n",
            encoding="utf-8",
        )
        if cached is not None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (env_dir / ".keelpin-ready").touch()
            try:
                env_dir.rename(cached)
                return True, cached, None, False
            except OSError:
                if (cached / ".keelpin-ready").is_file() and (cached / "metadata.json").is_file():
                    return True, cached, None, True
        return True, env_dir, None, False
    except (OSError, ValueError, KeyError, TypeError, KeelpinError) as exc:
        return False, None, sanitize_message(str(exc), [scratch]), False


def run_cli_fixture_once(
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
    python_exe: str = sys.executable,
    readonly_stage: bool = False,
) -> dict[str, Any]:
    """Run a trusted consumer fixture against a staged pinned CLI binary in a clean environment."""
    meta = load_strict_json((vpy / "metadata.json").read_text(encoding="utf-8"))
    run_dir = Path(tempfile.mkdtemp(prefix="cli_run_", dir=scratch_root))
    bin_dir = (vpy / "bin").resolve()
    bin_path = (bin_dir / meta["binary_filename"]).resolve()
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
    base_env = build_scrubbed_env(run_dir, extra_env=env_vars)
    base_env["PATH"] = os.pathsep.join((str(bin_dir), base_env["PATH"]))
    base_env["KEELPIN_CLI_BIN"] = str(bin_path)
    base_env["KEELPIN_CLI_BIN_DIR"] = str(bin_dir)
    base_env["KEELPIN_CLI_TOOL"] = str(meta["tool"])
    base_env["KEELPIN_CLI_VERSION"] = str(meta["version"])
    try:
        command = [python_exe, "-I", "-B", str(runner_script), str(cfg_path)]
        if readonly_stage and sandbox and sandbox["available"]:
            command = runtime.wrap_with_sandbox(
                command, sandbox_mode="bwrap", rw_dirs=[run_dir],
                ro_dirs=[consumer_root, vpy, runner_script], cwd=consumer_root, probe=sandbox,
            )[0]
        elif sandbox and sandbox["available"]:
            ro = [vpy] if not vpy.is_relative_to(scratch_root) else []
            command = runtime.wrap_with_sandbox(
                command, sandbox_mode="bwrap", rw_dirs=[scratch_root], ro_dirs=ro, cwd=consumer_root, probe=sandbox,
            )[0]
        proc = subprocess.run(
            command, capture_output=True, text=True, env=base_env, timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error_kind": "timeout", "detail": f"fixture exceeded {timeout_seconds}s timeout"}
    except runtime.RuntimeSandboxError as exc:
        raise KeelpinError(f"cannot configure bwrap sandbox: {exc}") from exc
    return _read_fixture_result(proc, [scratch_root, consumer_root, vpy])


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

def _assert_outside_repo(path: Path, repo_root: Path, flag_name: str) -> None:
    resolved = path.resolve()
    if resolved == repo_root or resolved.is_relative_to(repo_root):
        raise KeelpinError(
            f"refusing to write {flag_name} inside the consumer repository ({repo_root}); pass an explicit path outside --repo"
        )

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

def _required_fixture_path(root: Path, relative: str, fixtures_dir: Path | None) -> Path:
    try:
        path = _resolve_fixture_path(root, relative, fixtures_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        raise KeelpinError(f"invalid fixture or patch path: {relative!r}: {exc}") from exc
    if path is None:
        raise KeelpinError(f"fixture or patch file not found: {relative}")
    return path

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
