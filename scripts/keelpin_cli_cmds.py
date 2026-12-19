"""Keelpin CLI subcommand handlers and argument parser."""

from __future__ import annotations

import argparse
import copy
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__:
    from . import keelpin_runtime as runtime
    from .keelpin import _EVIDENCE_COMMANDS, _import_sibling, add_command, add_evidence_commands, root_parser
    from .keelpin_compare import (
        _execute_compare_with_lock,
        verify_compare_report,
    )
    from .keelpin_delete import _dispatch_delete_check, verify_delete_check_report
    from .keelpin_exec import (
        _assert_outside_repo,
        _delete_pinned_path,
        _fixtures_directory,
        _required_fixture_path,
        _write_output,
    )
    from .keelpin_lock import (
        COMPARE_SCHEMA,
        DELETE_CHECK_SCHEMA,
        EXIT_EDITION_DENIED,
        EXIT_ERROR,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        KeelpinError,
        find_artifact_path,
        load_lock_file,
        load_strict_json,
        pretty_json,
        sha256_bytes,
        sha256_file,
        validate_lock_data,
    )
    from .keelpin_report import render_delete_check_markdown, render_markdown_card
else:
    import keelpin_runtime as runtime
    from keelpin import _EVIDENCE_COMMANDS, _import_sibling, add_command, add_evidence_commands, root_parser
    from keelpin_compare import (
        _execute_compare_with_lock,
        verify_compare_report,
    )
    from keelpin_delete import _dispatch_delete_check, verify_delete_check_report
    from keelpin_exec import (
        _assert_outside_repo,
        _delete_pinned_path,
        _fixtures_directory,
        _required_fixture_path,
        _write_output,
    )
    from keelpin_lock import (
        COMPARE_SCHEMA,
        DELETE_CHECK_SCHEMA,
        EXIT_EDITION_DENIED,
        EXIT_ERROR,
        EXIT_MODIFICATO,
        EXIT_NON_VERIFICATO,
        EXIT_PRESERVATO,
        KeelpinError,
        find_artifact_path,
        load_lock_file,
        load_strict_json,
        pretty_json,
        sha256_bytes,
        sha256_file,
        validate_lock_data,
    )
    from keelpin_report import render_delete_check_markdown, render_markdown_card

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
        eco = data["ecosystem"]
        kind = {"node": "tarball", "cargo": "crate", "cli": "binary"}.get(eco, "wheel")
        for pv in data["pinned_versions"]:
            for art in pv["artifacts"]:
                ap = find_artifact_path(fls, art["filename"])
                if ap is None:
                    errors.append(f"missing {kind} artifact in --find-links: {art['filename']}")
                elif art.get("sha256") is not None and sha256_file(ap) != art["sha256"]:
                    errors.append(f"{kind} SHA-256 mismatch: {art['filename']}")
            for dep_w in pv.get("dependencies", []):
                ap = find_artifact_path(fls, dep_w["filename"])
                if ap is None:
                    errors.append(f"missing transitive {kind} in --find-links: {dep_w['filename']}")
                elif dep_w.get("sha256") is not None and sha256_file(ap) != dep_w["sha256"]:
                    errors.append(f"transitive {kind} SHA-256 mismatch: {dep_w['filename']}")
        for env in data["environments"]:
            for ba in env.get("base_artifacts", []):
                ap = find_artifact_path(fls, ba["filename"])
                if ap is None:
                    errors.append(f"missing base_artifact {kind} in --find-links: {ba['filename']}")
                elif ba.get("sha256") is not None and sha256_file(ap) != ba["sha256"]:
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

def cmd_draft_lock(args: argparse.Namespace) -> int:
    draft, status = _import_sibling("keelpin_authoring").build_draft_lock(args)
    _write_output(pretty_json(draft), args.out, force=args.force)
    return status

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
    eco = lock["ecosystem"]
    node = eco == "node"
    fixtures_dir = _fixtures_directory(args)
    artifact_kind = {"node": "tarball", "cargo": "crate", "cli": "binary"}.get(eco, "wheel")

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
            whl = _import_sibling("keelpin_authoring")._discover_artifact(find_links, dep_name, new_ver, node=node, ecosystem=eco)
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
    return handler(args, _import_sibling('keelpin_core'))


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

    pr_mod = _import_sibling("keelpin_pr")
    pr_p = pr_mod.add_pr_check_command(sub, add_command, _SandboxAction)
    pr_p.set_defaults(func=lambda a: pr_mod.cmd_pr_check(a, _import_sibling('keelpin_core')))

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
    draft_p.add_argument("--ecosystem", choices=("python", "node", "cargo", "cli"), help="adapter (default: auto-detected or python)")
    draft_p.add_argument("--package-manager", choices=("pip", "npm", "cargo", "cli"), help="optional explicit manager; must match the ecosystem")
    draft_p.add_argument("--manifest", help="relative manifest path (default: pyproject.toml, package.json, Cargo.toml, or tools.lock.json)")
    draft_p.add_argument("--find-links", type=Path, action="append", required=True, help="local artifact directory")
    draft_p.add_argument("--version", action="append", required=True, help="exact dependency version to pin (repeatable)")
    draft_p.add_argument("--fixture", action="append", required=True, help="relative fixture spec path[:entrypoint] (repeatable)")
    draft_p.add_argument("--mode", choices=("exact_match", "predicate", "equal_observation"), default="predicate")
    draft_p.add_argument("--env-id", help="environment id (default: py3-any, node20-any, cargo-any, or cli-any)")
    draft_p.add_argument("--python-requires", help="PEP 440 python_requires (default: >=3.11)")
    draft_p.add_argument("--node-requires", help="numeric Node release comparisons (default: >=20)")
    draft_p.add_argument("--cargo-requires", help="Cargo version comparison or 'any' (default: any)")
    draft_p.add_argument("--cli-requires", help="CLI runtime comparison or 'any' (default: any)")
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
    scan_p.add_argument("--include-tooling", action="store_true",
                        help="include non-runtime tooling, build, and docs paths")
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
        args = build_parser(edition, configure_evidence=any(arg in _EVIDENCE_COMMANDS for arg in argv)).parse_args(argv)
        return args.func(args)
    except runtime.EditionError as exc:
        sys.stderr.write(f"{exc}\n")
        return EXIT_EDITION_DENIED
    except SystemExit as exc:
        return 0 if exc.code == 0 else EXIT_ERROR
    except (KeelpinError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR
