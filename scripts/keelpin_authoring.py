"""Read-only authoring and lifecycle projections for lock/1."""

import argparse
from pathlib import Path
import re
import shlex
import tempfile
import tomllib
import sys
import tarfile
from typing import Any

if __package__:
    from . import keelpin_core as core
    from . import keelpin_native_locks as native
    from .keelpin_removal_plan import AUTHORITY
else:
    import keelpin_core as core
    import keelpin_native_locks as native
    from keelpin_removal_plan import AUTHORITY


def _lock_path(repo, args):
    return (repo / args.lock).resolve()


def _links(args):
    links = [p.resolve() for p in args.find_links]
    if not all(p.is_dir() for p in links):
        raise core.KeelpinError("--find-links must point to local directories")
    return links


def _emit(args, repo, report, *, protected=()):
    if args.out:
        core._assert_outside_repo(args.out, repo, "--out")
        if (args.out.resolve() in protected or args.out.is_symlink() or
                args.out.is_file() and args.out.stat().st_nlink > 1):
            raise core.KeelpinError("--out overlaps a protected input")
    core._write_output(core.pretty_json({**report, **AUTHORITY,
                                       "disposition": "generated" if args.out else "ephemeral"}),
                       args.out, force=args.force)


def _native_inventory(args, repo, lock, links):
    node = lock["ecosystem"] == "node"
    wheel_compat = None
    if not node:
        info = core._inspect_runtime(args, False)
        wheel_compat = lambda path: core._wheel_abi_error(path.name, info) is None
    return native.locked_artifacts(repo, lock["ecosystem"], lock["dependency"]["manifest"], links,
                                   native_lock_path=args.from_native_lock, wheel_compat_fn=wheel_compat)


def locked_target_inventory(args, repo, lock, links):
    _, entries = _native_inventory(args, repo, lock, links)
    name = lock["dependency"]["name"]
    if lock["ecosystem"] == "node":
        return [item for item in entries if item["name"] == name and item["install_path"] == f"node_modules/{name}"]
    return [item for item in entries if core.normalize_pep503(item["name"]) == core.normalize_pep503(name)]


def init(args):
    repo = args.repo.resolve()
    links = _links(args)
    options = vars(args).copy()
    options.update(out=None, env_id=None, node_requires=None, python_requires=None, package_manager=None,
                   base_requirements=None, platform="any", strict_hydrate=True, fixtures_dir=None)
    node = (args.ecosystem == "node" or args.manifest == "package.json" or
            args.ecosystem is None and (repo / "package.json").is_file() and not (repo / "pyproject.toml").is_file())
    manifest = args.manifest or ("package.json" if node else "pyproject.toml")
    if not core.is_safe_relative_path(manifest) or not (repo / manifest).resolve().is_relative_to(repo):
        raise core.KeelpinError("manifest must stay inside --repo")
    version = args.version or []
    if not version:
        extractor = core.parse_exact_node_dependency_version if node else core.parse_exact_dependency_version
        if pin := extractor(repo / manifest, args.dependency):
            version = [pin]
        elif args.auto or args.from_native_lock:
            provisional = {"ecosystem": "node" if node else "python",
                           "dependency": {"manifest": manifest, "name": args.dependency}}
            version = sorted({item["version"] for item in locked_target_inventory(args, repo, provisional, links)})
    if not version:
        raise core.KeelpinError("no explicit or native exact pin found; provide --version")
    options.update(version=version, ecosystem="node" if node else "python", manifest=manifest,
                   strict_hydrate=bool(args.auto or args.from_native_lock))
    fixture_path = "keelpin_fixtures/observe.mjs" if node else "keelpin_fixtures/observe.py"
    skeleton = None if args.fixture else (
        "export function observe(inputs) {\n  throw new Error('Declare the consumer observation first');\n}\n"
        if node else "def observe(inputs):\n    raise NotImplementedError('Declare the consumer observation first')\n"
    )
    if args.out:
        core._assert_outside_repo(args.out, repo, "--out")
    scratch_parent = Path(tempfile.gettempdir()).resolve()
    core._assert_outside_repo(scratch_parent, repo, "scratch directory")
    with tempfile.TemporaryDirectory(prefix="keelpin-init-", dir=scratch_parent) as tmp:
        if skeleton is not None:
            if (repo / fixture_path).exists():
                raise core.KeelpinError("a fixture already exists at the scaffold path; select it with --fixture")
            path = Path(tmp) / fixture_path
            path.parent.mkdir(parents=True)
            path.write_text(skeleton, encoding="utf-8")
            options.update(fixtures_dir=Path(tmp), fixture=[fixture_path])
        draft, status = core.build_draft_lock(argparse.Namespace(**options))
        checker = core._import_sibling("keelpin_discover").check_fixture_contract
        for prop in draft["properties"]:
            fixture = prop["fixture"]
            path = core._required_fixture_path(repo, fixture["path"], options["fixtures_dir"])
            check = checker(path, fixture["entrypoint"], args.mode, repo_root=repo if skeleton is None else Path(tmp))
            if not check["ok"]:
                raise core.KeelpinError("fixture cannot be scaffolded: " + "; ".join(check["errors"]))
            if args.mode == "exact_match":
                prop["comparison"]["expected"] = (core.load_strict_json(args.expected_json)
                                                   if args.expected_json is not None else None)
    if args.auto or args.from_native_lock:
        anchored = locked_target_inventory(args, repo, draft, links)
        for pin in draft["pinned_versions"]:
            matching = {item["local"][1] for item in anchored if item["version"] == pin["version"] and item["local"]}
            if not matching or any(a["sha256"] not in matching for a in pin["artifacts"]):
                raise core.KeelpinError(f"cannot anchor target version {pin['version']} to the native lock")
    ready = skeleton is None and (args.mode != "exact_match" or args.expected_json is not None) and status == 0
    # Keep incomplete drafts visibly separate from executable lock/1 documents.
    if not ready:
        draft = {**draft, "schema": "keelpin.unresolved-lock-draft/1"}
    _emit(args, repo, {"schema": "keelpin.init/1", "completion_state": "completed" if ready else "partial",
                      "draft_lock": draft, "oracle_state": "declared" if ready else "owner_input_required",
                      "fixture_scaffold": None if skeleton is None else {"path": fixture_path, "source": skeleton}})
    return status or (0 if ready else 1)


def fetch_plan(args):
    repo = args.repo.resolve()
    path = _lock_path(repo, args)
    lock, lock_sha = core.load_lock_file(path)
    links = _links(args)
    missing, rejected = [], []
    emitted = set()
    node = lock["ecosystem"] == "node"

    def need(name, version, hashes=(), integrity=None, filename=None):
        if not core.VERSION_RE.fullmatch(version):
            raise core.KeelpinError("native lock contains a version outside the offline exact-pin grammar")
        key = (name, version, tuple(hashes), integrity)
        if key in emitted:
            return
        emitted.add(key)
        command = shlex.join(["npm", "pack", "--ignore-scripts", "--", f"{name}@{version}"]) if node else None
        requirements = f"{name}=={version}" + "".join(f" --hash={sha}" for sha in hashes) if not node else None
        missing.append({"name": name, "version": version, "sha256s": list(hashes), "integrity": integrity,
                        "filename": filename, "requirements_line": requirements, "npm_pack": command})

    for pin in lock["pinned_versions"]:
        for env in lock["environments"]:
            for _, name, version, filename, sha, _ in core._lock_environment_artifacts(lock, pin["version"], env):
                if filename is None:
                    rejected.append({"name": name, "version": version, "reason": "unbound_target_for_environment"})
                    continue
                artifact = core.find_artifact_path(links, filename)
                if artifact is None or core.sha256_file(artifact) != sha:
                    need(name, version, [sha], filename=filename)
    native_ref = None
    if args.from_native_lock or args.auto:
        native_path, entries = _native_inventory(args, repo, lock, links)
        native_ref = {"path": native_path.relative_to(repo).as_posix(), "sha256": core.sha256_file(native_path)}
        for item in entries:
            if item["local"] is not None:
                continue
            if item["anchored"]:
                need(item["name"], item["version"], item.get("sha256s", []), item.get("integrity"))
            else:
                rejected.append({"name": item["name"], "version": item["version"], "reason": "native_digest_missing"})
    _emit(args, repo, {"schema": "keelpin.fetch-plan/1", "lock_sha256": lock_sha, "native_lock": native_ref,
                      "completion_state": "partial" if rejected else "completed",
                      "missing": missing, "unresolved": rejected}, protected=(path,))
    return 1 if rejected else 0


def _numeric(value):
    if re.fullmatch(r"\d+(?:\.\d+){0,2}", value) is None:
        return None
    parts = tuple(map(int, value.split(".")))
    return parts + (0,) * (3 - len(parts))


def _manifest_spec(repo, lock):
    node = lock["ecosystem"] == "node"
    binding = lock["dependency"]
    path = core._required_fixture_path(repo, binding["manifest"], None)
    if node:
        sections = core._node_dependency_sections(core._read_package_json(path))
        return sorted({section[binding["name"]] for section in sections.values()
                       if isinstance(section.get(binding["name"]), str)})
    meta = tomllib.loads(path.read_text(encoding="utf-8")).get("project", {})
    reqs = list(meta.get("dependencies", []))
    for group in meta.get("optional-dependencies", {}).values():
        reqs.extend(group)
    expressions = set()
    for req in reqs:
        match = re.fullmatch(r"\s*([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(.*)", req)
        if match and core.normalize_pep503(match[1]) == core.normalize_pep503(binding["name"]):
            expressions.add(match[2].strip())
    return sorted(expressions)


def due_report(args):
    repo = args.repo.resolve()
    path = _lock_path(repo, args)
    lock, lock_sha = core.load_lock_file(path)
    expressions = _manifest_spec(repo, lock)
    floor = None
    strict = False
    if len(expressions) == 1:
        text = expressions[0]
        node = lock["ecosystem"] == "node"
        separator = r"\s+" if node else r"\s*,\s*"
        bounds = [re.fullmatch(r"(>=|>|==|<=|<|[~^])?\s*(\d+(?:\.\d+){0,2})", part)
                  for part in re.split(separator, text)]
        if all(bounds):
            for bound in bounds:
                op = bound[1]
                if (node and op in (None, "^", "~")) or op in (">=", ">", "=="):
                    candidate = _numeric(bound[2]), op == ">"
                    if floor is None or candidate > (floor, strict):
                        floor, strict = candidate
    versions = sorted(pin["version"] for pin in lock["pinned_versions"])
    stale = [v for v in versions if floor is not None and _numeric(v) is not None
             and (_numeric(v) < floor or strict and _numeric(v) == floor)]
    report = {"schema": "keelpin.due/1", "lock_sha256": lock_sha, "declared_constraints": expressions,
                      "dependency": lock["dependency"]["name"], "ecosystem": lock["ecosystem"],
                      "completion_state": "completed" if floor is not None else "partial",
                      "floor": list(floor) if floor is not None else None, "strict_floor": strict,
                      "pins_below_floor": stale, "unclassified_pins": [v for v in versions if _numeric(v) is None],
                      "recheck_candidates": [w["id"] for w in lock["workarounds"]] if stale else [],
                      "limitation": "Manifest floor and pins are lifecycle signals, not removal evidence."}
    return report, 0 if floor is not None else 1


def due(args):
    repo = args.repo.resolve()
    report, status = due_report(args)
    _emit(args, repo, report, protected=(_lock_path(repo, args),))
    return status


def add_commands(sub):
    for command, handler in (("init", init), ("fetch-plan", fetch_plan), ("due", due)):
        parser = core.add_command(sub, command)
        parser.add_argument("--repo", type=Path, required=True)
        parser.add_argument("--out", type=Path)
        parser.add_argument("--force", action="store_true")
        parser.add_argument("--json", action="store_true", help="emit JSON (default)")
        if command in ("init", "fetch-plan"):
            parser.add_argument("--find-links", type=Path, action="append", required=True)
            group = parser.add_mutually_exclusive_group()
            group.add_argument("--auto", action="store_true")
            group.add_argument("--from-native-lock", type=Path)
            parser.add_argument("--python")
            parser.add_argument("--node")
        if command == "init":
            parser.add_argument("--dependency", required=True)
            parser.add_argument("--ecosystem", choices=("python", "node"))
            parser.add_argument("--manifest")
            parser.add_argument("--version", action="append")
            parser.add_argument("--fixture", action="append")
            parser.add_argument("--mode", choices=("exact_match", "predicate", "equal_observation"), default="exact_match")
            parser.add_argument("--expected-json")
        else:
            parser.add_argument("--lock", type=Path, default=Path("behavior.lock.json"))
        parser.set_defaults(func=handler)


def _discover_wheel(find_links: list[Path], dep_name: str, version: str, *, compat=None) -> Path:
    norm_prefix = core.normalize_pep503(dep_name).replace("-", "_")
    matches: list[Path] = []
    for root in find_links:
        for whl in sorted(root.glob("*.whl")):
            parts = whl.name.split("-")
            if (len(parts) >= 3 and core.normalize_pep503(parts[0]).replace("-", "_") == norm_prefix
                    and parts[1] == version and (compat is None or compat(whl))):
                matches.append(whl)
    if not matches:
        raise core.KeelpinError(f"no wheel matching {dep_name}=={version} found in --find-links")
    if len(matches) > 1:
        raise core.KeelpinError(
            f"multiple wheels match {dep_name}=={version} ({', '.join(m.name for m in matches)}); disambiguate wheelhouse"
        )
    return matches[0]


def _discover_artifact(
    find_links: list[Path], dep_name: str, version: str, *, node: bool = False, ecosystem: str | None = None,
) -> Path:
    eco = ecosystem or ("node" if node else "python")
    if eco == "python":
        return _discover_wheel(find_links, dep_name, version)
    if eco == "cargo":
        matches_c: list[Path] = []
        norm_dep = dep_name.replace("-", "_").lower()
        for directory in find_links:
            for pattern in ("*.crate", "*.tgz", "*.tar.gz"):
                for path in sorted(directory.glob(pattern)):
                    stem = path.name
                    for suffix in (".tar.gz", ".crate", ".tgz"):
                        if stem.endswith(suffix):
                            stem = stem[: -len(suffix)]
                            break
                    if stem in {f"{dep_name}-{version}", f"{norm_dep}-{version}"}:
                        matches_c.append(path)
        if not matches_c:
            raise core.KeelpinError(f"no crate matching {dep_name}@{version} found in --find-links")
        if len(matches_c) > 1:
            raise core.KeelpinError(f"multiple crates match {dep_name}@{version}; disambiguate --find-links")
        return matches_c[0]
    if eco == "cli":
        matches_b: list[Path] = []
        for directory in find_links:
            for candidate_name in (f"{dep_name}-{version}", f"{dep_name}_{version}", dep_name):
                cand = directory / candidate_name
                if cand.is_file():
                    matches_b.append(cand)
        if not matches_b:
            raise core.KeelpinError(f"no CLI binary matching {dep_name}@{version} found in --find-links")
        if len(matches_b) > 1:
            raise core.KeelpinError(f"multiple CLI binaries match {dep_name}@{version}; disambiguate --find-links")
        return matches_b[0]
    if not core.NPM_NAME_RE.fullmatch(dep_name) or not core.NPM_VERSION_RE.fullmatch(version):
        raise core.KeelpinError("Node pins require a valid npm name and exact SemVer version")
    matches = set()
    for directory in find_links:
        for path in directory.glob("*.tgz"):
            try:
                data = core._read_node_tarball_manifest(path)
            except (OSError, KeyError, ValueError, tarfile.TarError, KeelpinError):
                continue
            if data.get("name") == dep_name and data.get("version") == version:
                matches.add(path)
    if not matches:
        raise core.KeelpinError(f"no npm tarball matching {dep_name}@{version} found in --find-links")
    if len(matches) > 1:
        raise core.KeelpinError(f"multiple npm tarballs match {dep_name}@{version}; disambiguate --find-links")
    return matches.pop()

def build_draft_lock(args: argparse.Namespace) -> tuple[dict, int]:
    """Assemble a schema-valid keelpin.lock/1 draft without writing it."""
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise core.KeelpinError(f"consumer repository directory not found: {repo_root}")
    if args.out is not None:
        core._assert_outside_repo(args.out, repo_root, "--out")
    fixtures_dir = core._fixtures_directory(args)

    find_links = [p.resolve() for p in args.find_links]
    for fl in find_links:
        if not fl.is_dir():
            raise core.KeelpinError(f"--find-links directory not found: {fl}")

    native_name = args.from_native_lock.name if args.from_native_lock is not None else None
    cargo_req = getattr(args, "cargo_requires", None)
    cli_req = getattr(args, "cli_requires", None)
    ecosystem = args.ecosystem
    if ecosystem is None:
        if (cargo_req is not None or Path(args.manifest or "").name == "Cargo.toml"
                or args.package_manager == "cargo" or native_name in core.CARGO_LOCK_FILENAMES):
            ecosystem = "cargo"
        elif cli_req is not None or args.package_manager == "cli":
            ecosystem = "cli"
        elif (args.node_requires is not None or Path(args.manifest or "").name == "package.json"
              or args.package_manager == "npm" or native_name in core.NPM_LOCK_FILENAMES
              or (args.auto and args.manifest is None and args.python_requires is None
                  and args.package_manager is None and (repo_root / "package.json").is_file()
                  and not (repo_root / "pyproject.toml").is_file())):
            ecosystem = "node"
        elif (args.auto and args.manifest is None and args.python_requires is None
              and args.package_manager is None and (repo_root / "Cargo.toml").is_file()
              and not (repo_root / "pyproject.toml").is_file()):
            ecosystem = "cargo"
        else:
            ecosystem = "python"
    node = ecosystem == "node"
    cargo = ecosystem == "cargo"
    cli_eco = ecosystem == "cli"
    manager = {"node": "npm", "cargo": "cargo", "cli": "cli"}.get(ecosystem, "pip")
    if args.package_manager and args.package_manager != manager:
        raise core.KeelpinError(f"{ecosystem} draft-lock requires {manager}")
    if ((ecosystem != "python" and (args.python_requires is not None or args.base_requirements is not None))
            or (ecosystem != "node" and args.node_requires is not None)
            or (ecosystem != "cargo" and cargo_req is not None)
            or (ecosystem != "cli" and cli_req is not None)):
        raise core.KeelpinError("draft-lock runtime and base-requirements options must match the ecosystem")
    default_env = {"node": "node20-any", "cargo": "cargo-any", "cli": "cli-any"}.get(ecosystem, "py3-any")
    env_id = args.env_id if args.env_id is not None else default_env
    req_field = {"node": "node_requires", "cargo": "cargo_requires", "cli": "cli_requires"}.get(ecosystem, "python_requires")
    req_val = (
        (args.node_requires if args.node_requires is not None else ">=20") if node
        else (cargo_req if cargo_req is not None else "any") if cargo
        else (cli_req if cli_req is not None else "any") if cli_eco
        else (args.python_requires if args.python_requires is not None else ">=3.11")
    )
    env_entry: dict[str, Any] = {
        "id": env_id,
        req_field: req_val,
        "platform": args.platform,
        "env_vars": {"TZ": "UTC"},
    }
    if args.base_requirements is not None:
        br_rel = args.base_requirements.as_posix()
        if not core.is_safe_relative_path(br_rel):
            raise core.KeelpinError(f"--base-requirements must be a safe relative path inside --repo: {br_rel!r}")
        br_abs = repo_root / br_rel
        if not br_abs.is_file():
            raise core.KeelpinError(f"base_requirements file not found: {br_abs}")
        env_entry["base_requirements"] = {"path": br_rel, "sha256": core.sha256_file(br_abs)}

    default_manifest = {"node": "package.json", "cargo": "Cargo.toml", "cli": "tools.lock.json"}.get(ecosystem, "pyproject.toml")
    manifest_rel = args.manifest if args.manifest is not None else default_manifest
    wheel_compat = None
    hydrate_status = 0
    if args.from_native_lock is not None or args.auto:
        if ecosystem == "python":
            info = core._inspect_runtime(args, "python")
            def wheel_compat(path: Path) -> bool:
                return core._wheel_abi_error(path.name, info) is None
        try:
            hydrated = core._import_sibling("keelpin_native_locks").hydrate_base_artifacts(
                repo_root, ecosystem, args.dependency, find_links, native_lock_path=args.from_native_lock,
                manifest_rel=manifest_rel, wheel_compat_fn=wheel_compat, require_compatible_wheels=True,
            )
        except (OSError, ValueError) as exc:
            raise core.KeelpinError(f"cannot hydrate native lock: {exc}") from exc
        env_entry["base_artifacts"] = hydrated["base_artifacts"]
        if missing := hydrated["missing_from_find_links"]:
            packages = ", ".join(
                f"{item['name']}@{item['version']}" + (f" ({item['install_path']})" if "install_path" in item else "")
                for item in missing
            )
            print(f"{'error' if args.strict_hydrate else 'warning'}: no matching locked artifacts in --find-links: {packages}",
                  file=sys.stderr)
            if args.strict_hydrate:
                hydrate_status = core.EXIT_ERROR
    elif args.strict_hydrate:
        raise core.KeelpinError("--strict-hydrate requires --auto or --from-native-lock")

    pinned_versions: list[dict[str, Any]] = []
    for ver in args.version:
        artifact = (_discover_wheel(find_links, args.dependency, ver, compat=wheel_compat)
                    if ecosystem == "python"
                    else _discover_artifact(find_links, args.dependency, ver, ecosystem=ecosystem))
        pinned_versions.append(
            {
                "version": ver,
                "artifacts": [
                    {
                        "environment": env_id,
                        "filename": artifact.name,
                        "sha256": core.sha256_file(artifact),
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
        if not core.is_safe_relative_path(fix_rel):
            raise core.KeelpinError(f"--fixture path must be relative inside --repo: {fix_rel!r}")
        fix_abs = core._required_fixture_path(repo_root, fix_rel, fixtures_dir)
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
                    "sha256": core.sha256_file(fix_abs),
                    "entrypoint": entry,
                    "timeout_seconds": 15,
                },
                "environments": [env_id],
                "inputs": {},
            }
        )

    draft = {
        "schema": core.LOCK_SCHEMA,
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
    errs = core.validate_lock_data(draft)
    if errs:
        raise core.KeelpinError("drafted lock failed schema validation:\n- " + "\n- ".join(errs))

    return draft, hydrate_status
