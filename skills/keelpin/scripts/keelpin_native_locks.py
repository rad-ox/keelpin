"""Read consumer-native locks and assemble dependency artifacts entirely offline."""

from __future__ import annotations

import argparse
import base64
from collections import defaultdict
from collections.abc import Callable, Iterator
from copy import copy
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tomllib
from typing import Any
from urllib.parse import urlsplit


class NativeLockError(ValueError):
    """A native lock or local artifact cannot be used safely."""


_LOCKS = {
    "python": ("uv.lock", "requirements.lock", "requirements-lock.txt", "poetry.lock"),
    "node": ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"),
    "cargo": ("Cargo.lock",),
}
_SUPPORTED_LOCK_FORMATS = {
    "python": ("uv.lock", "poetry.lock", "requirements.lock", "requirements-lock.txt", "requirements.txt"),
    "node": ("package-lock.json", "npm-shrinkwrap.json"),
    "cargo": ("Cargo.lock",),
}
_UNSUPPORTED_LOCKS = {
    "python": ("Pipfile.lock", "pdm.lock", "pylock.toml"),
    "node": ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"),
    "cargo": (),
}
_PY_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PIN = re.compile(
    rf"(?P<name>{_PY_NAME})(?:\[{_PY_NAME}(?:\s*,\s*{_PY_NAME})*\])?"
    r"\s*==\s*(?P<version>[A-Za-z0-9][A-Za-z0-9.!+_-]*)(?P<hashes>(?:\s+--hash=sha256:[0-9a-fA-F]{64})*)"
)
_SHA256 = re.compile(r"sha256:[0-9a-fA-F]{64}")
_NPM_PART = r"[a-z0-9][a-z0-9._-]*"
_NPM_NAME = re.compile(rf"(?:@{_NPM_PART}/)?{_NPM_PART}")
_CARGO_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_CARGO_CHECKSUM = re.compile(r"^[0-9a-fA-F]{64}$")


def _normalize_python(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _normalize_cargo(name: str) -> str:
    return name.replace("-", "_").lower()


def _lock_names(ecosystem: str) -> tuple[str, ...]:
    try:
        return _LOCKS[ecosystem]
    except KeyError as exc:
        raise NativeLockError(f"unsupported ecosystem: {ecosystem}") from exc


def _inside_repo(repo_root: Path, path: Path) -> Path:
    if not path.resolve().is_relative_to(repo_root.resolve()):
        raise NativeLockError(f"path must stay inside the repository: {path.name}")
    return path


def discover_native_lock(repo_root: Path, ecosystem: str, manifest_rel: str) -> Path | None:
    """Return an absolute path beside the selected repository-relative manifest."""
    manifest = Path(manifest_rel)
    if manifest.is_absolute() or ".." in manifest.parts:
        raise NativeLockError("manifest must be a repository-relative path")
    root = repo_root.resolve()
    directory = _inside_repo(root, root / manifest.parent)
    for name in _lock_names(ecosystem):
        candidate = directory / name
        if candidate.is_file():
            return _inside_repo(root, candidate)
    return None


@dataclass
class _PythonPin:
    name: str
    version: str
    hashes: set[str] = field(default_factory=set)
    wheel_hashes: dict[str, set[str]] = field(default_factory=dict)
    other_hashes: set[str] = field(default_factory=set)

    def record(self) -> dict[str, str | None]:
        hashes = self.hashes.union(*self.wheel_hashes.values())
        return {"name": self.name, "version": self.version, "sha256": min(hashes or self.other_hashes, default=None)}


def _requirements_lines(path: Path) -> Iterator[tuple[int, str]]:
    start = 0
    parts: list[str] = []
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip()
        if not line:
            continue
        if not parts:
            start = number
        parts.append(line.removesuffix("\\").rstrip())
        if not line.endswith("\\"):
            yield start, " ".join(parts)
            parts.clear()
    if parts:
        raise NativeLockError(f"{path.name}:{start}: unfinished requirement continuation")


def _read_python_pins(path: Path) -> list[_PythonPin]:
    pins: list[_PythonPin] = []
    try:
        if path.name in {"requirements.lock", "requirements-lock.txt", "requirements.txt"}:
            for number, line in _requirements_lines(path):
                match = _PIN.fullmatch(line)
                if not match:
                    raise NativeLockError(
                        f"{path.name}:{number}: expected an exact == pin; URLs, editables and directives are unsupported"
                    )
                hashes = {token.removeprefix("--hash=").lower() for token in match["hashes"].split()}
                pins.append(_PythonPin(match["name"], match["version"], hashes))
        elif path.name in {"uv.lock", "poetry.lock"}:
            uv = path.name == "uv.lock"
            with path.open("rb") as handle:
                packages = tomllib.load(handle).get("package", [])
            if not isinstance(packages, list):
                raise NativeLockError(f"{path.name}: expected [[package]] entries")
            for package in packages:
                if not isinstance(package, dict):
                    raise NativeLockError(f"{path.name}: invalid package entry")
                source = package.get("source", {})
                if uv and isinstance(source, dict) and any(source.get(key) == "." for key in ("virtual", "editable")):
                    continue
                name, version = package.get("name"), package.get("version")
                if not isinstance(name, str) or not re.fullmatch(_PY_NAME, name) or not isinstance(version, str) or not version:
                    raise NativeLockError(f"{path.name}: package needs a name and version")
                pin = _PythonPin(name, version)
                artifacts = package.get("wheels" if uv else "files", [])
                if not isinstance(artifacts, list):
                    raise NativeLockError(f"{path.name}: invalid artifacts for {name}")
                for artifact in artifacts:
                    if not isinstance(artifact, dict):
                        raise NativeLockError(f"{path.name}: invalid artifact for {name}")
                    digest = artifact.get("hash")
                    if not isinstance(digest, str) or not digest.startswith("sha256:"):
                        continue
                    if not _SHA256.fullmatch(digest):
                        raise NativeLockError(f"{path.name}: invalid SHA-256 for {name}")
                    filename = artifact.get("filename" if uv else "file")
                    if uv and not filename and isinstance(artifact.get("url"), str):
                        try:
                            filename = PurePosixPath(urlsplit(artifact["url"]).path).name
                        except ValueError as exc:
                            raise NativeLockError(f"{path.name}: invalid wheel URL for {name}") from exc
                    if isinstance(filename, str) and filename.endswith(".whl"):
                        pin.wheel_hashes.setdefault(filename, set()).add(digest.lower())
                    elif not filename:
                        pin.hashes.add(digest.lower())
                    else:
                        pin.other_hashes.add(digest.lower())
                pins.append(pin)
        else:
            supported = ", ".join(_SUPPORTED_LOCK_FORMATS["python"])
            raise NativeLockError(f"unsupported Python native lock: {path.name} (supported: {supported})")
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise NativeLockError(f"cannot read {path.name}: {exc}") from exc
    return sorted(pins, key=lambda pin: (_normalize_python(pin.name), pin.version, pin.name))


def parse_python_native_lock(lock_path: Path, target_dep: str) -> list[dict[str, str | None]]:
    """Read pins; the digest is a deterministic representative if several are locked."""
    target = _normalize_python(target_dep)
    return [pin.record() for pin in _read_python_pins(lock_path) if _normalize_python(pin.name) != target]


def _valid_npm_name(name: str) -> bool:
    return (
        len(name) <= 214 and _NPM_NAME.fullmatch(name) is not None
        and name.rsplit("/", 1)[-1] not in {"node_modules", "favicon.ico"}
    )


def _node_install_name(path: str) -> str | None:
    if not path:
        return None
    parts = path.split("/")
    index = 0
    while index < len(parts):
        if parts[index] != "node_modules" or index + 1 >= len(parts):
            return None
        end = index + (3 if parts[index + 1].startswith("@") else 2)
        name = "/".join(parts[index + 1:end])
        if not _valid_npm_name(name):
            return None
        index = end
    return name


def is_safe_node_install_path(install_path: str) -> bool:
    """Accept only repetitions of node_modules/<package>, including scopes."""
    return _node_install_name(install_path) is not None


def _unique_json_keys(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in items:
        if key in obj:
            raise NativeLockError(f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _npm_v1_entries(dependencies: Any) -> Iterator[tuple[str, Any]]:
    pending = [("", dependencies)]
    while pending:
        prefix, children = pending.pop()
        if not isinstance(children, dict):
            raise NativeLockError("expected an npm dependencies object")
        for name, package in children.items():
            if not _valid_npm_name(name) or not isinstance(package, dict):
                raise NativeLockError(f"invalid npm dependency: {name}")
            path = f"{prefix}node_modules/{name}"
            yield path, package
            if "dependencies" in package:
                pending.append((f"{path}/", package["dependencies"]))


def _read_npm_pins(path: Path) -> list[dict[str, Any]]:
    if path.name in _UNSUPPORTED_LOCKS["node"] or path.suffix.lower() in {".yaml", ".yml", ".lockb"}:
        supported = ", ".join(_SUPPORTED_LOCK_FORMATS["node"])
        raise NativeLockError(f"{path.name} is unsupported; supported Node locks: {supported}")
    try:
        lock = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_keys)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise NativeLockError(f"cannot read {path.name}: {exc}") from exc
    if not isinstance(lock, dict) or type(lock.get("lockfileVersion")) is not int:
        raise NativeLockError(f"{path.name}: expected an npm lockfileVersion")
    version = lock["lockfileVersion"]
    if version in (2, 3) and isinstance(lock.get("packages"), dict):
        entries = lock["packages"].items()
    elif version == 1:
        entries = _npm_v1_entries(lock.get("dependencies", {}))
    else:
        raise NativeLockError(f"{path.name}: unsupported npm lock version or missing packages map")
    pins: list[dict[str, Any]] = []
    for install_path, package in entries:
        if install_path == "":
            continue
        install_name = _node_install_name(install_path)
        if install_name is None or not isinstance(package, dict):
            raise NativeLockError(f"invalid npm package install path or entry: {install_path}")
        name, version = package.get("name", install_name), package.get("version")
        if not isinstance(name, str) or not _valid_npm_name(name) or not isinstance(version, str) or not version:
            raise NativeLockError(f"{install_path}: expected an npm package name and version")
        pin = {"name": name, "version": version, "install_path": install_path}
        integrity = package.get("integrity")
        if isinstance(integrity, str) and integrity:
            pin["integrity"] = integrity
        pins.append(pin)
    return sorted(pins, key=lambda pin: pin["install_path"])


def parse_npm_package_lock(lock_path: Path, target_dep: str) -> list[dict[str, Any]]:
    """Read the exact npm install tree, excluding only the top-level target."""
    return [pin for pin in _read_npm_pins(lock_path) if pin["install_path"] != f"node_modules/{target_dep}"]


def _read_cargo_pins(path: Path) -> list[dict[str, Any]]:
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise NativeLockError(f"cannot read {path.name}: {exc}") from exc
    if not isinstance(data, dict):
        raise NativeLockError(f"{path.name}: expected a TOML table")
    lock_version = data.get("version")
    if lock_version is not None and (type(lock_version) is not int or lock_version not in (3, 4)):
        raise NativeLockError(f"{path.name}: unsupported Cargo.lock version {lock_version!r} (expected 3 or 4)")
    packages = data.get("package")
    if not isinstance(packages, list):
        raise NativeLockError(f"{path.name}: expected [[package]] entries")
    pins: list[dict[str, Any]] = []
    for package in packages:
        if not isinstance(package, dict):
            raise NativeLockError(f"{path.name}: invalid [[package]] entry")
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not _CARGO_NAME.fullmatch(name) or not isinstance(version, str) or not version:
            raise NativeLockError(f"{path.name}: package needs a valid name and version")
        source = package.get("source")
        if source is not None and not isinstance(source, str):
            raise NativeLockError(f"{path.name}: invalid source for {name}")
        checksum = package.get("checksum")
        digest: str | None = None
        if checksum is not None:
            if not isinstance(checksum, str) or not _CARGO_CHECKSUM.fullmatch(checksum):
                raise NativeLockError(f"{path.name}: invalid SHA-256 checksum for {name}@{version}")
            digest = f"sha256:{checksum.lower()}"
        pin: dict[str, Any] = {"name": name, "version": version, "sha256": digest}
        if source is not None:
            pin["source"] = source
        pins.append(pin)
    return sorted(pins, key=lambda pin: (pin["name"], pin["version"], pin.get("source", "")))


def parse_cargo_lock(lock_path: Path, target_dep: str | None = None) -> list[dict[str, Any]]:
    """Read Cargo.lock v3/v4 packages deterministically, optionally excluding target_dep."""
    pins = _read_cargo_pins(lock_path)
    if target_dep is None:
        return pins
    target = _normalize_cargo(target_dep)
    return [pin for pin in pins if _normalize_cargo(pin["name"]) != target]


def parse_cargo_lock_versions(lock_path: Path, dep_name: str) -> list[str]:
    """Return sorted unique versions for dep_name in Cargo.lock."""
    pins = _read_cargo_pins(lock_path)
    exact = sorted({pin["version"] for pin in pins if pin["name"] == dep_name})
    if exact:
        return exact
    target = _normalize_cargo(dep_name)
    return sorted({pin["version"] for pin in pins if _normalize_cargo(pin["name"]) == target})


def _crate_index(find_links: list[Path]) -> dict[tuple[str, str], list[Path]]:
    indexed: dict[tuple[str, str], list[Path]] = defaultdict(list)
    filenames: set[str] = set()
    for directory in find_links:
        for pattern in ("*.crate", "*.tgz", "*.tar.gz"):
            for path in sorted(directory.glob(pattern)):
                if path.name in filenames or not path.is_file():
                    continue
                filenames.add(path.name)
                stem = path.name
                for suffix in (".tar.gz", ".crate", ".tgz"):
                    if stem.endswith(suffix):
                        stem = stem[: -len(suffix)]
                        break
                match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_-]*)-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)", stem)
                if match:
                    indexed[match[1], match[2]].append(path)
                    norm = _normalize_cargo(match[1])
                    if norm != match[1]:
                        indexed[norm, match[2]].append(path)
    return indexed


def _crate_members(archive: tarfile.TarFile, destination: Path) -> tuple[str, list[tarfile.TarInfo]]:
    top_dirs: set[str] = set()
    members: list[tarfile.TarInfo] = []
    checked_parents: set[str] = {""}
    for member in archive:
        parts = member.name.split("/")
        if (
            not parts or any(part in {"", ".", ".."} for part in parts)
            or "\\" in member.name or ":" in member.name or any(ord(c) < 32 for c in member.name)
            or not (member.isdir() or member.isfile())
        ):
            raise NativeLockError(f"unsafe crate archive member: {member.name!r}")
        top_dirs.add(parts[0])
        if len(top_dirs) > 1:
            raise NativeLockError("crate archive must contain a single top-level directory")
        parent = member.name.rpartition("/")[0]
        if parent not in checked_parents:
            _checked_destination(destination, parent)
            checked_parents.add(parent)
        members.append(member)
    if not top_dirs:
        raise NativeLockError("crate archive is empty")
    return next(iter(top_dirs)), members


def extract_verified_crate(crate_path: Path, expected_sha256: str, dest_dir: Path) -> Path:
    """Verify SHA-256 and safely extract a local .crate tarball without executing code."""
    if dest_dir.is_symlink():
        raise NativeLockError("crate extraction directory must not be a symlink")
    if not hasattr(tarfile, "data_filter"):
        raise NativeLockError("a security-patched Python with tarfile data filtering is required")
    if not _SHA256.fullmatch(expected_sha256):
        raise NativeLockError(f"expected a SHA-256 digest for {crate_path.name}")
    digest = expected_sha256.lower()
    try:
        with crate_path.open("rb") as handle:
            actual = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
            if actual != digest:
                raise NativeLockError(f"SHA-256 mismatch for crate {crate_path.name}")
            handle.seek(0)
            with tarfile.open(fileobj=handle, mode="r:gz") as archive:
                top_dir, members = _crate_members(archive, dest_dir)
                dest_dir.mkdir(parents=True, exist_ok=True)
                archive.extractall(dest_dir, members=members, filter="data")
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise NativeLockError(f"cannot extract crate {crate_path.name}: {exc}") from exc
    return dest_dir / top_dir


def _artifact_index(find_links: list[Path], *, node: bool) -> dict[tuple[str, str], list[Path]]:
    indexed: dict[tuple[str, str], list[Path]] = defaultdict(list)
    filenames: set[str] = set()
    for directory in find_links:
        for path in sorted(directory.glob("*.tgz" if node else "*.whl")):
            if path.name in filenames or not path.is_file():
                continue
            # Consumers resolve the returned basename against find-links in order.
            filenames.add(path.name)
            if node:
                try:
                    with tarfile.open(path, "r:gz") as archive:
                        member = archive.getmember("package/package.json")
                        if not member.isfile() or member.size > 4 * 1024 * 1024:
                            continue
                        handle = archive.extractfile(member)
                        if handle is None:
                            continue
                        with handle:
                            manifest = json.load(handle, object_pairs_hook=_unique_json_keys)
                except (OSError, EOFError, ValueError, KeyError, tarfile.TarError, RecursionError):
                    continue
                if not isinstance(manifest, dict):
                    continue
                name, version = manifest.get("name"), manifest.get("version")
                if not isinstance(name, str) or not isinstance(version, str):
                    continue
            else:
                parts = path.stem.split("-")
                if len(parts) not in (5, 6):
                    continue
                name, version = _normalize_python(parts[0]), parts[1]
            indexed[name, version].append(path)
    return indexed


def _local_artifact(
    candidates: list[Path],
    sha256s: dict[Path, str],
    *,
    python_pin: _PythonPin | None = None,
    integrity: str = "",
) -> tuple[Path, str] | None:
    sha512 = {token[7:].split("?", 1)[0] for token in integrity.split() if token.startswith("sha512-")}
    for path in candidates:
        locked_hashes = None
        if python_pin is not None and (python_pin.hashes or python_pin.wheel_hashes or python_pin.other_hashes):
            locked_hashes = python_pin.wheel_hashes.get(path.name, set()) | python_pin.hashes
            if not locked_hashes:
                continue
        if path not in sha256s or sha512:
            try:
                with path.open("rb") as handle:
                    if sha512:
                        actual = base64.b64encode(hashlib.file_digest(handle, "sha512").digest()).decode("ascii")
                        if actual not in sha512:
                            continue
                        handle.seek(0)
                    sha256s[path] = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
            except OSError as exc:
                raise NativeLockError(f"cannot hash artifact {path.name}: {exc}") from exc
        digest = sha256s[path]
        if locked_hashes is None or digest in locked_hashes:
            return path, digest
    return None


def locked_artifacts(repo_root: Path, ecosystem: str, manifest_rel: str, find_links: list[Path], *,
                     native_lock_path: Path | None = None, wheel_compat_fn=None) -> tuple[Path, list[dict]]:
    """Resolve the locked inventory (including the target), never trusting unanchored bytes."""
    root = repo_root.resolve()
    path = (_inside_repo(root, root / native_lock_path) if native_lock_path else
            discover_native_lock(root, ecosystem, manifest_rel))
    if path is None or not path.is_file():
        raise NativeLockError("no supported native lock found for the selected manifest")
    sha256s: dict[Path, str] = {}
    entries = []
    if ecosystem == "cargo":
        crate_idx = _crate_index(find_links)
        for pin in _read_cargo_pins(path):
            checksum = pin.get("sha256")
            candidates = crate_idx.get((pin["name"], pin["version"]), []) or crate_idx.get(
                (_normalize_cargo(pin["name"]), pin["version"]), []
            )
            match = None
            if checksum:
                for cand in candidates:
                    if cand not in sha256s:
                        with cand.open("rb") as handle:
                            sha256s[cand] = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
                    if sha256s[cand] == checksum:
                        match = (cand, checksum)
                        break
            entries.append({
                "name": pin["name"], "version": pin["version"],
                "sha256s": [checksum] if checksum else [],
                "anchored": bool(checksum), "local": match,
            })
        return path, entries
    node = ecosystem == "node"
    index = _artifact_index(find_links, node=node)
    if node:
        for pin in _read_npm_pins(path):
            integrity = pin.get("integrity", "")
            anchored = any(re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", token) for token in integrity.split())
            match = _local_artifact(index.get((pin["name"], pin["version"]), []), sha256s,
                                    integrity=integrity) if anchored else None
            entries.append({**pin, "anchored": anchored, "local": match})
    else:
        for pin in _read_python_pins(path):
            accepted = sorted(pin.hashes.union(*pin.wheel_hashes.values()))
            candidates = index.get((_normalize_python(pin.name), pin.version), [])
            if wheel_compat_fn:
                candidates = [p for p in candidates if wheel_compat_fn(p)]
            match = _local_artifact(candidates, sha256s, python_pin=pin) if accepted else None
            entries.append({"name": pin.name, "version": pin.version, "sha256s": accepted,
                            "anchored": bool(accepted), "local": match})
    return path, entries


def hydrate_base_artifacts(
    repo_root: Path,
    ecosystem: str,
    target_dep: str,
    find_links: list[Path],
    *,
    native_lock_path: Path | None = None,
    manifest_rel: str | None = None,
    wheel_compat_fn: Callable[[Path], bool] | None = None,
    require_compatible_wheels: bool = False,
) -> dict[str, Any]:
    """Match local files to locked pins, honoring available SHA-256/SHA-512 lock hashes.

    Wheel compatibility is a preference unless require_compatible_wheels is set. Relative
    explicit lock paths are interpreted relative to the repository.
    """
    _lock_names(ecosystem)
    root = repo_root.resolve()
    node = ecosystem == "node"
    cargo = ecosystem == "cargo"
    if native_lock_path is None:
        selected_manifest = manifest_rel or ("package.json" if node else ("Cargo.toml" if cargo else "pyproject.toml"))
        lock_path = discover_native_lock(root, ecosystem, selected_manifest)
        if lock_path is None:
            manifest_dir = _inside_repo(root, root / Path(selected_manifest).parent)
            for unsupported_name in _UNSUPPORTED_LOCKS[ecosystem]:
                candidate = manifest_dir / unsupported_name
                if candidate.is_file():
                    supported = ", ".join(_SUPPORTED_LOCK_FORMATS[ecosystem])
                    raise NativeLockError(
                        f"unsupported native lock found ({unsupported_name}); supported {ecosystem} locks: {supported}"
                    )
    else:
        if ".." in native_lock_path.parts:
            raise NativeLockError("native lock path must not contain parent traversal")
        lock_path = _inside_repo(root, root / native_lock_path)
    if lock_path is None or not lock_path.is_file():
        raise NativeLockError("no native lock found for the selected manifest")

    artifacts: list[dict[str, str]] = []
    missing: list[dict[str, str]] = []
    skipped: list[dict[str, Any]] = []
    if cargo:
        crate_idx = _crate_index(find_links)
        sha256s_cargo: dict[Path, str] = {}
        target = _normalize_cargo(target_dep)
        for pin in _read_cargo_pins(lock_path):
            if _normalize_cargo(pin["name"]) == target:
                skipped.append(pin)
                continue
            if "source" not in pin and pin.get("sha256") is None:
                continue
            candidates = crate_idx.get((pin["name"], pin["version"]), []) or crate_idx.get(
                (_normalize_cargo(pin["name"]), pin["version"]), []
            )
            expected_sha = pin.get("sha256")
            found = None
            for cand in candidates:
                if cand not in sha256s_cargo:
                    with cand.open("rb") as handle:
                        sha256s_cargo[cand] = "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()
                if expected_sha is None or sha256s_cargo[cand] == expected_sha:
                    found = (cand, sha256s_cargo[cand])
                    break
            if found is None:
                missing.append({"name": pin["name"], "version": pin["version"]})
            else:
                artifacts.append({
                    "name": pin["name"], "version": pin["version"],
                    "filename": found[0].name, "sha256": found[1],
                })
        return {
            "native_lock": lock_path.relative_to(root).as_posix(),
            "base_artifacts": artifacts,
            "missing_from_find_links": missing,
            "skipped_target": skipped,
        }
    index = _artifact_index(find_links, node=node)
    sha256s: dict[Path, str] = {}

    def match(name: str, version: str, candidates: list[Path], *, install_path: str | None = None,
              python_pin: _PythonPin | None = None, integrity: str = "") -> None:
        identity = {"name": name, "version": version}
        if install_path is not None:
            identity["install_path"] = install_path
        artifact = _local_artifact(candidates, sha256s, python_pin=python_pin, integrity=integrity)
        if artifact is None:
            missing.append(identity)
        else:
            path, digest = artifact
            if install_path == f"node_modules/{name}":
                identity.pop("install_path")
            artifacts.append({**identity, "filename": path.name, "sha256": digest})

    if node:
        for pin in _read_npm_pins(lock_path):
            name, version, install_path = pin["name"], pin["version"], pin["install_path"]
            if install_path == f"node_modules/{target_dep}":
                skipped.append(pin)
            else:
                match(name, version, index.get((name, version), []), install_path=install_path,
                      integrity=pin.get("integrity", ""))
    else:
        target = _normalize_python(target_dep)
        for pin in _read_python_pins(lock_path):
            name = _normalize_python(pin.name)
            if name == target:
                skipped.append(pin.record())
                continue
            candidates = index.get((name, pin.version), [])
            if wheel_compat_fn is not None:
                if require_compatible_wheels:
                    candidates = [path for path in candidates if wheel_compat_fn(path)]
                elif len(candidates) > 1:
                    candidates = sorted(candidates, key=lambda path: not wheel_compat_fn(path))
            match(pin.name, pin.version, candidates, python_pin=pin)
    return {
        "native_lock": lock_path.relative_to(root).as_posix(),
        "base_artifacts": artifacts,
        "missing_from_find_links": missing,
        "skipped_target": skipped,
    }


def _checked_destination(root: Path, relative: str) -> Path:
    destination = root
    for part in relative.split("/"):
        destination /= part
        if destination.is_symlink():
            raise NativeLockError(f"symlink in extraction destination: {relative}")
    return destination


def _package_members(archive: tarfile.TarFile, destination: Path) -> Iterator[tarfile.TarInfo]:
    checked_parents = {""}
    for member in archive:
        if member.name == "package" and member.isdir():
            continue
        prefix, _, name = member.name.partition("/")
        if (
            prefix != "package" or any(part in {"", ".", "..", "node_modules"} for part in name.split("/"))
            or "\\" in name or ":" in name or any(ord(c) < 32 for c in name)
            or not (member.isdir() or member.isfile())
        ):
            raise NativeLockError(f"unsafe tarball member: {member.name!r}")
        parent = name.rpartition("/")[0]
        if parent not in checked_parents:
            _checked_destination(destination, parent)
            checked_parents.add(parent)
        target = destination / name
        try:
            mode = target.lstat().st_mode
        except FileNotFoundError:
            mode = 0
        if mode and not (member.isdir() and stat.S_ISDIR(mode)):
            raise NativeLockError(f"tarball member would overwrite an existing entry: {name}")
        stripped = copy(member)
        stripped.name = name
        yield stripped


def extract_verified_node_tree(env_dir: Path, entries: list[dict[str, Any]]) -> None:
    """Install without running package code, in a single-writer build directory.

    Discard the build directory on failure.
    """
    planned: dict[str, tuple[Path, str, Path]] = {}
    if env_dir.is_symlink():
        raise NativeLockError("environment directory must not be a symlink")
    if not hasattr(tarfile, "data_filter"):
        raise NativeLockError("a security-patched Python with tarfile data filtering is required")
    for entry in entries:
        name = entry.get("name")
        if not isinstance(name, str) or not _valid_npm_name(name):
            raise NativeLockError("invalid npm package name")
        install_path = entry.get("install_path")
        if install_path is None:
            install_path = f"node_modules/{name}"
        if not isinstance(install_path, str) or not is_safe_node_install_path(install_path):
            raise NativeLockError(f"unsafe npm install_path: {install_path!r}")
        if install_path in planned:
            raise NativeLockError(f"duplicate npm install_path: {install_path}")
        tarball, digest = entry.get("tarball_path"), entry.get("expected_sha256")
        if not isinstance(tarball, Path) or tarball.suffix != ".tgz":
            raise NativeLockError(f"{install_path}: expected a local .tgz path")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise NativeLockError(f"{install_path}: expected a SHA-256 digest")
        destination = _checked_destination(env_dir, install_path)
        planned[install_path] = tarball, digest.lower(), destination

    for install_path, (tarball, digest, destination) in sorted(planned.items()):
        try:
            with tarball.open("rb") as handle:
                if "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest() != digest:
                    raise NativeLockError(f"SHA-256 mismatch for {install_path}")
                handle.seek(0)
                with tarfile.open(fileobj=handle, mode="r:gz") as archive:
                    destination.mkdir(parents=True, exist_ok=True)
                    archive.extractall(destination, members=_package_members(archive, destination), filter="data")
        except (OSError, EOFError, tarfile.TarError) as exc:
            raise NativeLockError(f"cannot extract {install_path}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect-lock", help="inspect a native lock against local artifacts")
    inspect.add_argument("--repo", type=Path, default=Path("."))
    inspect.add_argument("--ecosystem", choices=tuple(_LOCKS), required=True)
    inspect.add_argument("--dependency", required=True)
    inspect.add_argument("--find-links", type=Path, action="append", default=[])
    inspect.add_argument("--native-lock", type=Path)
    inspect.add_argument("--manifest")
    args = parser.parse_args(argv)
    try:
        result = hydrate_base_artifacts(
            args.repo, args.ecosystem, args.dependency, args.find_links,
            native_lock_path=args.native_lock, manifest_rel=args.manifest,
        )
    except NativeLockError as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
