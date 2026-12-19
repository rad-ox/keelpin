"""Read-only discovery, preflight, and concise Keelpin report rendering."""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any


_AUTHORITY = {"owner_decision": None, "action_authority": "none"}
_JS_TOKEN = re.compile(
    r"(?P<comment>//[^\r\n]*|/\*[\s\S]*?\*/)|"
    r"""(?P<literal>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`)"""
)


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _compact(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _mask(text: str) -> str:
    return re.sub(r"[^\r\n]", " ", text)


def _js_code(source: str) -> str:
    return _JS_TOKEN.sub(lambda match: _mask(match[0]), source)


def _label(value: Any, limit: int = 100) -> str:
    text = " ".join(str(value).split())
    encoded = text.encode("utf-8", errors="backslashreplace")
    if len(encoded) > limit:
        return encoded[:limit - 3].decode("utf-8", errors="ignore") + "..."
    return encoded.decode("utf-8")


def render_brief_report(report: dict[str, Any], *, lock: dict[str, Any] | None = None) -> str:
    """Render bounded output without silently clipping individual observations."""
    schema = report.get("schema")
    if schema == "keelpin.delete-check/2":
        if __package__:
            from .keelpin_removal import render_brief
        else:
            from keelpin_removal import render_brief
        return render_brief(report)
    if schema not in {"keelpin.compare/1", "keelpin.delete-check/1", "keelpin.bisect/1"}:
        raise ValueError("expected keelpin.compare/1, keelpin.delete-check/1, or keelpin.bisect/1")
    scope = report.get("scope", {})
    summary = report.get("summary", {})
    manifest = report.get("execution_manifest", {})
    status = summary.get("overall_status", report.get("overall_status"))
    status = status if status in {"preservato", "modificato", "non verificato"} else "non verificato"
    matrix = report.get("matrix", [])
    counts = summary.get("counts", {})
    prop_inputs = (
        {
            p["id"]: p.get("inputs")
            for p in lock.get("properties", [])
            if isinstance(p, dict) and isinstance(p.get("id"), str) and p.get("inputs")
        }
        if isinstance(lock, dict) else {}
    )
    versions = scope.get("supported_versions") or scope.get("versions")
    if not versions:
        versions = [scope.get("base_version"), scope.get("candidate_version")]
    version_text = ", ".join(_label(version, 45) for version in versions if version is not None)
    isolation = manifest.get("isolation_mode", report.get("isolation_mode"))
    isolation_label = "bwrap" if "bwrap" in str(isolation).casefold() else "local" if isolation else "unknown"
    cache = manifest.get("cache_status", report.get("cache_status"))
    if cache is None:
        used = manifest.get("cache_used")
        cache = "used" if used is True else "not used" if used is False else "unknown"
    lines = [
        f"{status.upper()} — {schema[8:-2]}",
        f"Dependency: {_label(scope.get('dependency', report.get('dependency', 'unknown')))}",
        f"Versions: {_label(version_text or 'unknown')}",
    ]
    if schema == "keelpin.bisect/1" and not matrix and "evaluated_steps" in report:
        unvisited = report.get("unvisited_versions", [])
        lines.append(
            f"Comparisons: {_label(report.get('comparisons_run', len(report.get('evaluated_steps', []))), 20)}"
            f"/{_label(report.get('total_candidates', len(versions or [])), 20)}"
            f" · unvisited={_label(len(unvisited), 20)}"
        )
    else:
        lines.append(
            f"Cells: {_label(summary.get('total_cells', len(matrix)), 20)} total; " + ", ".join(
                f"{key}={_label(counts.get(key, sum(row.get('status') == key for row in matrix)), 20)}"
                for key in ("preservato", "modificato", "non verificato"))
        )
    lines += [
        f"completion_state: {_label(report.get('completion_state', 'unknown'), 40)}",
        f"Isolation: {isolation_label} · cache: {_label(cache, 40)}",
        "owner_decision: null",
        "action_authority: none",
    ]
    if schema == "keelpin.bisect/1":
        lines += [
            f"Last good: {_label(report.get('last_good_version') or 'not isolated', 60)}",
            f"First breaking: {_label(report.get('first_breaking_version') or 'not isolated', 60)}",
        ]
        if matrix or "evaluated_steps" not in report:
            lines.append(
                f"Comparisons: {_label(report.get('comparisons_run', '?'), 20)}/{_label(report.get('total_candidates', '?'), 20)}"
            )
        if report.get("inference"):
            lines.append(f"Inference: {_label(report['inference'], 60)}")
        if report.get("change_kinds"):
            kinds = ", ".join(_label(k, 30) for k in report["change_kinds"])
            lines.append(f"Change kinds: {_label(kinds, 80)}")
        if report.get("reason"):
            lines.append(f"Reason: {_label(report['reason'], 100)}")
    changed = [cell for cell in matrix if cell.get("status") != "preservato"]
    omitted = 0
    for cell in changed:
        if len(lines) >= 14:
            omitted += 1
            continue
        sides = (("with", "with_workaround"), ("without", "without_workaround")) if (
            schema == "keelpin.delete-check/1"
        ) else (("base", "base"), ("candidate", "candidate"))
        observations = []
        for label, key in sides:
            side = cell.get(key, cell.get(label))
            observation = _compact(side["observed"]) if isinstance(side, dict) and "observed" in side else "(unavailable)"
            observations.append(f"{label}={observation}")
        ident = " / ".join(_label(cell[key], 60) for key in
                           ("workaround_id", "property_id", "environment", "version") if key in cell)
        reason = _label(cell.get("reason", cell.get("status", "unverified")), 60)
        base_bullet = f"- {ident or 'cell'} ({reason}): " + " vs ".join(observations)
        bullet = base_bullet
        pid = cell.get("property_id")
        if pid in prop_inputs:
            with_input = f"{base_bullet} [input={_label(_compact(prop_inputs[pid]), 80)}]"
            if len("\n".join([*lines, with_input, ""]).encode("utf-8")) <= 1470:
                bullet = with_input
        if len("\n".join([*lines, bullet, ""]).encode("utf-8")) > 1470:
            omitted += 1
        else:
            lines.append(bullet)
    if omitted:
        lines.append(f"{omitted} non-preserved cells omitted; see JSON.")
    return "\n".join(lines) + "\n"


def _tool_record(command: list[str], *, env: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        result = subprocess.run(command, env=env, capture_output=True, encoding="utf-8",
                                errors="replace", timeout=5, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"available": False, "version": None, **_AUTHORITY}
    lines = (result.stdout or result.stderr).splitlines()
    version = re.search(r"\bv?(\d+(?:\.\d+)+[\w.+-]*)", lines[0]) if lines else None
    return {"available": result.returncode == 0,
            "version": version[1] if result.returncode == 0 and version else None, **_AUTHORITY}


def _runtime():
    return importlib.import_module(f"{__package__}.keelpin_runtime" if __package__ else "keelpin_runtime")


def _bwrap_available(runtime, edition: str) -> bool:
    if edition != "enterprise":
        return False
    try:
        return runtime.probe_bwrap()["available"]
    except (OSError, subprocess.SubprocessError):
        return False


def build_doctor_report(*, python_exe: str | None = None, node_exe: str | None = None) -> dict[str, Any]:
    """Probe local programs without installing packages or contacting registries."""
    python = python_exe or sys.executable
    node = node_exe or "node"
    runtime = _runtime()
    edition = runtime.active_edition()

    def version_record(version: str | None) -> dict[str, Any]:
        return {"available": bool(version), "version": version, **_AUTHORITY}

    try:
        info = runtime.inspect_python_runtime(python_exe)
        python_record = version_record(info["version_str"])
        pip_record = version_record(info["pip_version"])
    except (OSError, ValueError, subprocess.SubprocessError):
        python_record = _tool_record([python, "-I", "-B", "--version"])
        pip_record = _tool_record([python, "-I", "-B", "-m", "pip", "--version"])

    try:
        info = runtime.inspect_node_runtime(node_exe)
        node_record = version_record(info["node_version"])
        npm_record = version_record(info["npm_version"])
    except (OSError, ValueError, subprocess.SubprocessError):
        node_record = _tool_record([node, "--version"])
        npm_record = _tool_record(["npm", "--version"]) if node_exe is None else version_record(None)

    ssh = shutil.which("ssh-keygen") is not None
    tools = {
        "python": python_record,
        "pip": pip_record,
        "node": node_record,
        "npm": npm_record,
        "git": _tool_record(["git", "--version"]),
        "ssh-keygen": {"available": ssh, "version": None, **_AUTHORITY},
        "bwrap": {"available": _bwrap_available(runtime, edition), "version": None, **_AUTHORITY},
    }
    return {"schema": "keelpin.doctor/1", **_AUTHORITY, "tools": tools,
            "edition": edition, "capabilities": runtime.edition_capabilities(edition)}


def render_doctor_text(report: dict[str, Any]) -> str:
    lines = [f"Keelpin doctor ({report['edition']})", "owner_decision: null · action_authority: none"]
    for name, tool in report["tools"].items():
        state = (tool.get("version") or "available") if tool["available"] else "unavailable"
        lines.append(f"{name}: {state}")
    return "\n".join(lines) + "\n"


_MODES = {"exact_match": None, "predicate": "satisfied", "equal_observation": "ok"}
_PYTHON_DRY_RUN = """\
import importlib.util
import json
import os
from pathlib import Path
import sys

def read_only(event, args):
    writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    if ((event == 'open' and args[2] is not None and args[2] & writes)
            or event.startswith(('subprocess.', 'socket.', 'ctypes.', 'shutil.'))
            or event in {'os.chdir', 'os.chmod', 'os.chown', 'os.fork', 'os.forkpty',
                         'os.link', 'os.mkdir', 'os.remove', 'os.rename', 'os.rmdir',
                         'os.symlink', 'os.truncate', 'os.utime', 'os.exec', 'os.posix_spawn',
                         'os.system', 'os.setxattr', 'os.removexattr'}):
        raise PermissionError('operation blocked by fixture precheck')

path, entrypoint, inputs = sys.argv[1:]
sys.path.insert(0, str(Path.cwd()))
sys.addaudithook(read_only)
spec = importlib.util.spec_from_file_location('_keelpin_fixture', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
value = getattr(module, entrypoint)(json.loads(inputs))
payload = json.dumps(value, allow_nan=False)
print('__KEELPIN_DRY_RUN__:' + payload)
"""
_NODE_DRY_RUN = """\
import {pathToFileURL} from 'node:url';
const [path, entrypoint, inputs] = process.argv.slice(1);
const fixture = await import(pathToFileURL(path).href);
const result = await fixture[entrypoint](JSON.parse(inputs));
const payload = JSON.stringify(result, (_, value) => {
    if (value === undefined || typeof value === 'function' || typeof value === 'symbol'
        || (typeof value === 'number' && !Number.isFinite(value))) throw new TypeError('Expected JSON');
    return value;
});
console.log('__KEELPIN_DRY_RUN__:' + payload);
"""


def _fixture_example(entrypoint: str, suffix: str, key: str | None) -> tuple[str, str]:
    shape = "Return any JSON value. Keelpin compares it with comparison.expected."
    if key:
        shape = f'Return {{"{key}": bool, "observed": <JSON value>, "detail"?: str}}.'
    if not re.fullmatch(r"[a-zA-Z_$][a-zA-Z0-9_$]*", entrypoint):
        entrypoint = "observe"
    if suffix == ".mjs":
        value = f'{{{key}: true, observed: inputs}}' if key else "inputs"
        declaration = "export default function observe" if entrypoint == "default" else f"export function {entrypoint}"
        return shape, f"{declaration}(inputs) {{\n  return {value};\n}}"
    value = f'{{"{key}": True, "observed": inputs}}' if key else "inputs"
    return shape, f"def {entrypoint}(inputs):\n    return {value}"


def _js_export(source: str, entrypoint: str) -> bool:
    code = _js_code(source)
    name = re.escape(entrypoint)
    function = r"(?:async\s+)?function"
    callable_assignment = rf"(?:{function}\b|(?:async\s+)?(?:\([^)]*\)|[\w$]+)\s*=>)"
    if re.search(rf"\bexport\s+{function}\s+{name}(?![\w$])\s*\(", code):
        return True
    if re.search(rf"\bexport\s+(?:const|let|var)\s+{name}\s*=\s*{callable_assignment}", code):
        return True
    if entrypoint == "default" and re.search(rf"\bexport\s+default\s+{callable_assignment}", code):
        return True
    aliases = []
    for export in re.finditer(r"\bexport\s*\{([^}]*)\}(?!\s*from\b)", code):
        for binding in export[1].split(","):
            names = re.split(r"\s+as\s+", binding.strip())
            if names[-1] == entrypoint:
                aliases.append(names[0])
    if entrypoint == "default":
        aliases.extend(re.findall(r"\bexport\s+default\s+([\w$]+)\s*;", code))
    return any(re.search(rf"\b{function}\s+{re.escape(alias)}\s*\(|"
                         rf"\b(?:const|let|var)\s+{re.escape(alias)}\s*=\s*{callable_assignment}", code)
               for alias in aliases if alias)


def _shape_error(raw: Any, key: str | None) -> str | None:
    if key and (not isinstance(raw, dict) or type(raw.get(key)) is not bool or "observed" not in raw):
        return f"Expected an object with boolean '{key}' and an 'observed' field."
    return None


def _python_fixture_error(source: bytes, entrypoint: str, key: str | None) -> str | None:
    tree = ast.parse(source, filename="<fixture>")
    compile(tree, "<fixture>", "exec")
    function = next((node for node in reversed(tree.body) if
                     isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == entrypoint), None)
    if function is None:
        return "Entrypoint must be defined as a module-level function."
    if isinstance(function, ast.AsyncFunctionDef):
        return "Python fixture entrypoint must be synchronous."
    if key:
        for statement in function.body:
            if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Dict):
                continue
            keys: dict[str, ast.expr] = {}
            for field, value in zip(statement.value.keys, statement.value.values):
                if not isinstance(field, ast.Constant) or not isinstance(field.value, str):
                    break
                keys[field.value] = value
            else:
                if (key not in keys or "observed" not in keys or
                        isinstance(keys[key], ast.Constant) and type(keys[key].value) is not bool):
                    return _shape_error({}, key)
    return None


def _dry_fixture(path: Path, entrypoint: str, inputs: dict[str, Any], root: Path) -> tuple[Any, str | None]:
    if path.suffix == ".py":
        command = [sys.executable, "-I", "-B", "-X", "utf8", "-c", _PYTHON_DRY_RUN]
    else:
        command = ["node", "--permission", "--allow-fs-read=*",
                   "--input-type=module", "-e", _NODE_DRY_RUN, "--"]
    try:
        def run():
            return subprocess.run([*command, str(path), entrypoint, _compact(inputs)], cwd=root,
                                  capture_output=True, encoding="utf-8", errors="replace", timeout=5)

        process = run()
        if path.suffix == ".mjs" and process.stderr.startswith("node: bad option: --permission"):
            command[1] = "--experimental-permission"
            process = run()
        marker = "__KEELPIN_DRY_RUN__:"
        if process.returncode == 0:
            for line in reversed(process.stdout.splitlines()):
                if line.startswith(marker):
                    return json.loads(line[len(marker):]), None
        return None, "Fixture execution or JSON serialization failed in the current runtime."
    except subprocess.TimeoutExpired:
        return None, "Fixture dry run timed out."
    except OSError:
        return None, "Fixture runtime is unavailable."
    except (ValueError, TypeError):
        return None, "Fixture inputs or result are not JSON."


def check_fixture_contract(
    fixture_path: Path, entrypoint: str, mode: str, *, inputs: dict[str, Any] | None = None,
    repo_root: Path | None = None, dry_run: bool = False,
) -> dict[str, Any]:
    """Check a fixture statically and optionally execute trusted code for shape only."""
    known_mode = mode in _MODES
    key = _MODES.get(mode)
    shape, snippet = _fixture_example(entrypoint, fixture_path.suffix, key)
    errors = []
    dry_run_performed = False
    root = repo_root.resolve() if repo_root is not None else None
    path = (root / fixture_path if root is not None else fixture_path).resolve()
    digest = None
    if not known_mode:
        errors.append("Mode must be exact_match, predicate, or equal_observation.")
    if root is not None and not path.is_relative_to(root):
        errors.append("Fixture path must stay inside the repository root.")
    elif path.suffix not in {".py", ".mjs"}:
        errors.append("Fixture must be a .py or .mjs file.")
    elif not path.is_file():
        errors.append("Fixture file does not exist or is not a regular file.")
    else:
        try:
            data = path.read_bytes()
            digest = _digest(data)
            error = (_python_fixture_error(data, entrypoint, key) if path.suffix == ".py"
                     else None if _js_export(data.decode("utf-8-sig"), entrypoint) else
                     "Entrypoint must be exported as a locally defined function.")
            if error:
                errors.append(error)
        except SyntaxError as error:
            errors.append(f"Invalid Python syntax at line {error.lineno}: {error.msg}")
        except (OSError, UnicodeError, RecursionError, ValueError):
            errors.append("Fixture could not be read or parsed.")
    if dry_run and not errors:
        dry_run_performed = True
        value, execution_error = _dry_fixture(path, entrypoint, inputs if inputs is not None else {},
                                              root or path.parent)
        error = execution_error or _shape_error(value, key)
        if error:
            errors.append(error)
    return {"schema": "keelpin.fixture-contract/1", **_AUTHORITY, "ok": not errors,
            "entrypoint": entrypoint, "mode": mode, "sha256": digest, "required_return": shape,
            "snippet": snippet, "dry_run_performed": dry_run_performed, "errors": errors,
            "limitations": ["Precheck only; no target dependencies or preservation verdict. "
                            "Dry run is for trusted fixtures only; it is not a security sandbox."]}


def scan_workarounds(*args, **kwargs):
    plugin = _runtime().edition_plugin("pro", "scan-workarounds")
    return plugin.scan_workarounds(*args, **kwargs)


def render_scan_markdown(result: dict[str, Any]) -> str:
    return _runtime().edition_plugin("pro", "scan-workarounds").render_scan_markdown(result)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan-workarounds", help="find unverified workaround candidates")
    scan.add_argument("--repo", type=Path, default=Path("."))
    scan.add_argument("--dependency")
    scan.add_argument("--include-tests", action="store_true")
    scan.add_argument("--include-tooling", action="store_true",
                      help="include non-runtime tooling, build, and docs paths")
    scan.add_argument("--max-candidates", type=int, default=50)
    scan.add_argument("--format", choices=("md", "json"), default="md")
    brief = commands.add_parser("brief", help="render a native JSON report (use - for stdin)")
    brief.add_argument("report", type=Path)
    brief.add_argument("--lock", type=Path, help="optional matching behavior.lock.json to display discriminating inputs")
    doctor = commands.add_parser("doctor", help="check available local tooling")
    doctor.add_argument("--python-exe")
    doctor.add_argument("--node-exe")
    doctor.add_argument("--format", choices=("text", "json"), default="text")
    fixture = commands.add_parser("check-fixture", help="precheck a fixture entrypoint and return contract")
    fixture.add_argument("fixture", type=Path)
    fixture.add_argument("--entrypoint", default="observe")
    fixture.add_argument("--mode", choices=tuple(_MODES), required=True)
    fixture.add_argument("--repo", type=Path)
    fixture.add_argument("--dry-run", action="store_true", help="execute a trusted fixture in the current runtime")
    fixture.add_argument("--inputs", type=json.loads, default={})
    args = parser.parse_args(argv)
    runtime = _runtime()
    status = 0
    try:
        if args.command == "scan-workarounds":
            result = scan_workarounds(
                args.repo, dependency=args.dependency, include_tests=args.include_tests,
                include_tooling=args.include_tooling, max_candidates=args.max_candidates,
            )
            if args.format == "md":
                print(render_scan_markdown(result), end="")
                return 0
        elif args.command == "brief":
            report = json.load(sys.stdin) if args.report == Path("-") else json.loads(
                args.report.read_text(encoding="utf-8"))
            lock_obj = None
            if args.lock is not None:
                lock_bytes = args.lock.read_bytes()
                expected_sha = report.get("consumer", {}).get("lock_sha256")
                if expected_sha and _digest(lock_bytes) != expected_sha:
                    raise ValueError("--lock SHA-256 does not match report consumer.lock_sha256")
                lock_obj = json.loads(lock_bytes.decode("utf-8"))
            print(render_brief_report(report, lock=lock_obj), end="")
            return 0
        elif args.command == "doctor":
            result = build_doctor_report(python_exe=args.python_exe, node_exe=args.node_exe)
            if args.format == "text":
                print(render_doctor_text(result), end="")
                return 0
        else:
            if not isinstance(args.inputs, dict):
                raise ValueError("--inputs must be a JSON object")
            result = check_fixture_contract(args.fixture, args.entrypoint, args.mode, inputs=args.inputs,
                                            repo_root=args.repo, dry_run=args.dry_run)
            status = 0 if result["ok"] else 1
        print(json.dumps(result, indent=2, sort_keys=True))
    except runtime.EditionError as error:
        parser.exit(runtime.EXIT_EDITION_DENIED, f"{error}\n")
    except (OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"error: {error}\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
