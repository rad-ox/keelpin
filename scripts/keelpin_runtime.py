"""Interpreter probes, wheel preflight, and offline fixture execution primitives."""

from __future__ import annotations

import argparse
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Mapping

if __package__:
    from .keelpin_editions import (
        EDITIONS, EXIT_EDITION_DENIED, EditionError, RuntimeSandboxError,
        active_edition, edition_capabilities, edition_plugin, require_edition,
    )
else:
    try:
        from keelpin_editions import (
            EDITIONS, EXIT_EDITION_DENIED, EditionError, RuntimeSandboxError,
            active_edition, edition_capabilities, edition_plugin, require_edition,
        )
    except ModuleNotFoundError:
        import importlib.util as _importlib_util

        _ed_spec = _importlib_util.spec_from_file_location(
            "keelpin_editions", Path(__file__).resolve().with_name("keelpin_editions.py")
        )
        assert _ed_spec is not None and _ed_spec.loader is not None
        _ed_mod = _importlib_util.module_from_spec(_ed_spec)
        _ed_spec.loader.exec_module(_ed_mod)
        EDITIONS = _ed_mod.EDITIONS
        EXIT_EDITION_DENIED = _ed_mod.EXIT_EDITION_DENIED
        EditionError = _ed_mod.EditionError
        RuntimeSandboxError = _ed_mod.RuntimeSandboxError
        active_edition = _ed_mod.active_edition
        edition_capabilities = _ed_mod.edition_capabilities
        edition_plugin = _ed_mod.edition_plugin
        require_edition = _ed_mod.require_edition

RuntimeInfo = Mapping[str, Any]
WheelTag = tuple[str, str, str]


def _executable(value: Path | str | None, default: str) -> str:
    target = os.fspath(value) if value is not None else default
    found = shutil.which(os.path.abspath(target) if isinstance(value, Path) else target)
    if found is None:
        raise FileNotFoundError(f"executable not found: {target}")
    # Resolving symlinks would bypass venv interpreters and some runtime shims.
    return os.path.abspath(found)


def _output(cmd: list[str], *, env: dict[str, str] | None = None) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=5, env=env).stdout.strip()


def _python_runtime_data() -> dict[str, Any]:
    import platform
    import struct
    import sysconfig
    from importlib.metadata import PackageNotFoundError, version

    try:
        pip_version = version("pip")
    except PackageNotFoundError:
        pip_version = None

    libc = None
    if sys.platform == "linux":
        try:
            libc = os.confstr("CS_GNU_LIBC_VERSION")
        except (AttributeError, OSError, ValueError):
            pass

    major, minor, micro = sys.version_info[:3]
    name = sys.implementation.name
    impl = {"cpython": "cp", "pypy": "pp"}.get(name, name)
    soabi = sysconfig.get_config_var("SOABI") or ""
    abi = f"{impl}{major}{minor}"
    if impl == "cp":
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            abi += "t"
        if sysconfig.get_config_var("Py_DEBUG") or hasattr(sys, "gettotalrefcount"):
            abi += "d"
    elif impl == "pp" and soabi.startswith("pypy"):
        abi = "_".join(soabi.split("-")[:2])

    platform_tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    if sys.platform == "linux" and struct.calcsize("P") == 4:
        platform_tag = {"linux_x86_64": "linux_i686", "linux_aarch64": "linux_armv8l"}.get(platform_tag, platform_tag)
    return dict(
        version_tuple=(major, minor, micro), version_str=f"{major}.{minor}.{micro}", implementation=impl,
        abi_tag=abi, platform=sys.platform, machine=platform.machine(), pip_version=pip_version,
        platform_tag=platform_tag, glibc_version=libc, mac_version=platform.mac_ver()[0] if sys.platform == "darwin" else None,
    )


def _glibc_version(value: str | None) -> tuple[int, int] | None:
    match = re.fullmatch(r"(?:glibc )?(\d+)\.(\d+)", value or "")
    return (int(match[1]), int(match[2])) if match else None


def _linux_tags(native: str, glibc: tuple[int, int] | None) -> list[str]:
    arch = native.removeprefix("linux_")
    legacy2014 = {"x86_64", "i686", "aarch64", "armv7l", "ppc64", "ppc64le", "s390x"}
    floors = (
        dict.fromkeys(legacy2014 | {"armv8l"}, 17)
        | dict.fromkeys(("x86_64", "i686"), 5)
        | {"loongarch64": 36, "riscv64": 27}
    )
    tags: list[str] = []
    if glibc is not None and arch in floors:
        # Older glibc major versions retain their own compatibility floor.
        major, minor = glibc
        versions = [(major, minor), *((old, 50) for old in range(major - 1, 1, -1))]
        for glibc_major, last_minor in versions:
            floor = floors[arch] if glibc_major == 2 else 0
            for glibc_minor in range(last_minor, floor - 1, -1):
                tags.append(f"manylinux_{glibc_major}_{glibc_minor}_{arch}")
                if glibc_major != 2:
                    continue
                if glibc_minor == 17 and arch in legacy2014:
                    tags.append(f"manylinux2014_{arch}")
                if glibc_minor in (5, 12) and arch in {"x86_64", "i686"}:
                    tags.append(f"manylinux{1 if glibc_minor == 5 else 2010}_{arch}")
    return [*tags, native, "any"]


def _mac_tags(native: str, version: str, machine: str) -> list[str]:
    target = re.fullmatch(r"macosx_(\d+)_(\d+)_(.+)", native)
    release = re.match(r"(\d+)\.(\d+)", version)
    if target is None or release is None:
        return [native, "any"]
    major, minor = int(release[1]), int(release[2])
    arch = machine.lower() if target[3] == "universal2" else target[3]
    x86_formats = ("x86_64", "intel", "fat64", "fat32", "universal2", "universal")
    if major >= 11:
        formats = x86_formats if arch == "x86_64" else (arch, "universal2")
        versions = [(m, 0, formats) for m in range(major, 10, -1)]
        legacy = formats if arch == "x86_64" else ("universal2",)
        versions.extend((10, m, legacy) for m in range(16, 3, -1))
    elif major == 10 and arch in {"x86_64", "i386"}:
        formats = x86_formats if arch == "x86_64" else ("i386", "intel", "fat32", "fat", "universal")
        versions = [(10, m, formats) for m in range(minor, 3, -1)]
    else:
        return [native, "any"]
    return [f"macosx_{m}_{n}_{fmt}" for m, n, formats in versions for fmt in formats] + ["any"]


def inspect_python_runtime(python_exe: Path | str | None = None) -> dict[str, Any]:
    """Probe the selected interpreter once, without importing pip or invoking a shell."""
    exe = _executable(python_exe, sys.executable)
    if exe == os.path.abspath(sys.executable):
        info = _python_runtime_data()
    else:
        probe = ("import json, runpy, sys; "
                 "print(json.dumps(runpy.run_path(sys.argv[1])['_python_runtime_data']()))")
        info = json.loads(_output([exe, "-I", "-B", "-c", probe, str(Path(__file__).resolve())]))
    info["executable"] = exe
    info["version_tuple"] = tuple(info["version_tuple"])
    info["glibc_version"] = _glibc_version(info["glibc_version"])
    native = info["platform_tag"]
    if info["platform"] == "linux":
        tags = _linux_tags(native, info["glibc_version"])
    elif info["platform"] == "darwin":
        tags = _mac_tags(native, info["mac_version"] or "", info["machine"])
    else:
        tags = [native, "any"]
    info["platform_tags"] = tags
    return info


def inspect_node_runtime(
    node_exe: Path | str | None = None, npm_exe: Path | str | None = None
) -> dict[str, Any]:
    """Probe Node and its selected npm; prefer npm beside an explicitly selected Node."""
    node = _executable(node_exe, "node")
    npm_name = "npm.cmd" if os.name == "nt" else "npm"
    adjacent_npm = Path(node).with_name(npm_name)
    npm = _executable(npm_exe if npm_exe is not None else (
        adjacent_npm if node_exe is not None and adjacent_npm.is_file() else None
    ), npm_name)
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("NODE_", "NPM_CONFIG_"))}
    env["PATH"] = os.pathsep.join((str(Path(node).parent), os.environ.get("PATH", os.defpath)))
    env["NPM_CONFIG_USERCONFIG"] = os.devnull
    info = json.loads(_output([node, "-p", "JSON.stringify([process.version, process.platform])"], env=env))
    node_version, platform = info
    node_version = node_version.removeprefix("v")
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+].+)?", node_version)
    if match is None:
        raise ValueError(f"unrecognized Node version: {node_version!r}")
    npm_version = _npm_manifest_version(npm) or _output([npm, "--version"], env=env)
    return {
        "executable": node, "node_executable": node, "npm_executable": npm,
        "node_version": node_version, "version_tuple": tuple(map(int, match.groups())),
        "npm_version": npm_version, "platform": platform,
    }


def inspect_cargo_runtime(cargo_exe: Path | str | None = None) -> dict[str, Any]:
    """Probe Cargo and rustc when present without requiring network or failing for offline-only mode."""
    import platform

    base = {
        "available": False,
        "executable": None,
        "cargo_version": "offline",
        "rustc_version": "offline",
        "version_tuple": None,
        "platform": sys.platform,
        "machine": platform.machine(),
        "python_executable": os.path.abspath(sys.executable),
    }
    try:
        cargo = _executable(cargo_exe, "cargo")
    except FileNotFoundError:
        if cargo_exe is not None:
            raise
        return base
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("CARGO_")}
    env["CARGO_NET_OFFLINE"] = "true"
    try:
        cargo_out = _output([cargo, "--version"], env=env)
    except (OSError, subprocess.SubprocessError):
        if cargo_exe is not None:
            raise
        return base
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", cargo_out)
    cargo_ver = match[0] if match else cargo_out
    ver_tuple = tuple(map(int, match.groups())) if match else None
    rustc_ver = "unavailable"
    rustc_path = shutil.which("rustc")
    if rustc_path:
        try:
            rustc_out = _output([rustc_path, "--version"], env=env)
            rm = re.search(r"(\d+)\.(\d+)\.(\d+)", rustc_out)
            rustc_ver = rm[0] if rm else rustc_out
        except (OSError, subprocess.SubprocessError):
            pass
    return {
        **base,
        "available": True,
        "executable": cargo,
        "cargo_version": cargo_ver,
        "rustc_version": rustc_ver,
        "version_tuple": ver_tuple,
    }


def inspect_cli_runtime() -> dict[str, Any]:
    """Probe local host runtime metadata for pinned CLI binary comparison."""
    import platform

    major, minor, micro = sys.version_info[:3]
    return {
        "available": True,
        "executable": os.path.abspath(sys.executable),
        "cli_runtime_version": f"{major}.{minor}.{micro}",
        "version_tuple": (major, minor, micro),
        "platform": sys.platform,
        "machine": platform.machine(),
    }


def _npm_manifest_version(executable: str) -> str | None:
    # Standard npm symlinks point at the CLI inside npm's own installed package.
    # Shims and custom launchers still need a --version probe.
    cli = Path(executable).resolve()
    if cli.name != "npm-cli.js" or cli.parent.name != "bin":
        return None
    try:
        manifest = json.loads((cli.parent.parent / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(manifest, dict) and manifest.get("name") == "npm":
        version = manifest.get("version")
        if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?", version):
            return version
    return None


_TAG_FIELD = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*", re.IGNORECASE | re.ASCII)


def _wheel_tag_fields(filename: Path | str) -> WheelTag:
    name = Path(filename).name
    parts = name.removesuffix(".whl").split("-")
    if (
        not name.endswith(".whl") or len(parts) not in (5, 6)
        or not parts[0] or not parts[1]
        or (len(parts) == 6 and not re.fullmatch(r"[0-9][A-Za-z0-9_]*", parts[2]))
        or not all(_TAG_FIELD.fullmatch(field) for field in parts[-3:])
    ):
        raise ValueError(f"invalid wheel filename: {name!r}")
    return parts[-3].lower(), parts[-2].lower(), parts[-1].lower()


def parse_wheel_tags(filename: Path | str) -> set[WheelTag]:
    """Expand a valid wheel filename's compressed tag fields into (Python, ABI, platform) triples."""
    py, abi, platform = _wheel_tag_fields(filename)
    return set(itertools.product(py.split("."), abi.split("."), platform.split(".")))


def _normalize_machine(machine: str) -> str:
    machine = machine.lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)


def _native_platform(runtime: RuntimeInfo) -> str:
    if runtime.get("platform_tag"):
        return runtime["platform_tag"]
    platform = runtime["platform"]
    arch = _normalize_machine(runtime.get("machine", ""))
    if platform == "win32":
        return {"x86_64": "win_amd64", "aarch64": "win_arm64", "i686": "win32", "x86": "win32"}.get(arch, platform)
    return f"{platform}_{arch}" if arch else platform


def _platform_tags(runtime: RuntimeInfo, native: str) -> set[str]:
    reported = runtime.get("platform_tags")
    if reported is not None:
        return {"any", *reported}
    if runtime["platform"] != "linux":
        return {"any", native}
    libc = runtime.get("glibc_version")
    if "glibc_version" not in runtime and sys.platform == "linux":
        try:
            libc = os.confstr("CS_GNU_LIBC_VERSION")
        except (AttributeError, ValueError, OSError):
            pass
    return set(_linux_tags(native, _glibc_version(libc) if isinstance(libc, str) else libc))


def _supports_abi(py: str, abi: str, runtime: RuntimeInfo) -> bool:
    major, minor = runtime["version_tuple"][:2]
    impl, native = runtime["implementation"], runtime["abi_tag"]
    exact_py = f"{impl}{major}{minor}"
    if abi == "none":
        if py == exact_py or py == f"py{major}":
            return True
        generic = re.fullmatch(fr"py{major}(\d+)", py)
        return generic is not None and int(generic[1]) <= minor
    if abi == "abi3":
        floor = re.fullmatch(r"cp3(\d+)", py)
        return bool(impl == "cp" and major == 3 and "t" not in native and floor and 2 <= int(floor[1]) <= minor)
    return py == exact_py and (abi == native or (impl == "cp" and abi == native.removesuffix("d")))


def check_wheel_abi_compatibility(
    filename: Path | str, runtime: RuntimeInfo
) -> tuple[bool, str | None]:
    """Check ABI and platform together; malformed wheel filenames raise ValueError."""
    native = _native_platform(runtime)
    platforms = _platform_tags(runtime, native)
    if any(plat in platforms and _supports_abi(py, abi, runtime) for py, abi, plat in parse_wheel_tags(filename)):
        return True, None
    fields = "-".join(_wheel_tag_fields(filename))
    implementation = {"cp": "CPython", "pp": "PyPy"}.get(runtime["implementation"], runtime["implementation"])
    return False, (
        f"wheel digest verified, but ABI/platform tags ({fields}) are incompatible with "
        f"{implementation} {runtime['version_str']} ({runtime['abi_tag']}/{native}); "
        "pass --python pointing to a compatible interpreter"
    )


def probe_bwrap() -> dict[str, Any]:
    return edition_plugin("enterprise", "--sandbox bwrap").probe_bwrap(_output)


SANDBOX_WORK_ROOT = Path("/tmp") / "keelpin-work"


def wrap_with_sandbox(
    cmd: list[str], *, sandbox_mode: str, rw_dirs: list[Path], ro_dirs: list[Path] | None = None,
    cwd: Path | None = None, probe: dict[str, Any] | None = None,
    ro_mounts: list[tuple[Path, Path]] | None = None,
) -> tuple[list[str], str, str]:
    """Mount only caller-vetted disposable writable directories in the OS sandbox.

    The local modes are cooperative fixture guards, not security boundaries.
    """
    if sandbox_mode not in {"local", "bwrap", "auto"}:
        raise ValueError(f"unknown sandbox mode: {sandbox_mode!r}")
    if not cmd:
        raise ValueError("sandbox command must not be empty")
    if sandbox_mode != "local":
        plugin = edition_plugin("enterprise", f"--sandbox {sandbox_mode}")
        probe = probe_bwrap() if probe is None else probe
        try:
            wrapped = plugin.wrap_with_bwrap(
                cmd, sandbox_mode=sandbox_mode, rw_dirs=rw_dirs, ro_dirs=ro_dirs, cwd=cwd, probe=probe,
                **({"ro_mounts": ro_mounts} if ro_mounts is not None else {}),
            )
        except plugin.SandboxError as exc:
            raise RuntimeSandboxError(str(exc)) from exc
        if wrapped is not None:
            return wrapped
    exe = Path(cmd[0]).stem.lower()
    if exe in {"node", "nodejs"} or (len(cmd) > 1 and Path(cmd[1]).suffix in {".js", ".cjs", ".mjs"}):
        return cmd, "npm_isolated_env_js_guard", "blocked_javascript_level"
    return cmd, "venv_isolated_env_socket_guard", "blocked_in_runner_not_os_sandbox"


PYTHON_RUNNER_CODE = r"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import urllib.request

MARKER = "__KEELPIN_RESULT__:"
_original_socket = socket.socket
_original_socketpair = socket.socketpair
_attempted_network = False
_loading_fixture = True
_NETWORK_MESSAGE = "network access blocked during keelpin fixture execution"


class KeelpinNetworkBlockedError(PermissionError):
    pass


def _blocked_network(*args, **kwargs):
    global _attempted_network
    _attempted_network = True
    raise KeelpinNetworkBlockedError(_NETWORK_MESSAGE)


class _GuardedSocket(_original_socket):
    def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
        if family != socket.AF_UNIX and not (family == -1 and fileno is not None):
            # Libraries such as urllib3 probe IPv6 support at import. Deny
            # fresh IP socket allocation without latching a caught probe;
            # no socket exists and therefore no bind or egress is possible.
            if _loading_fixture and fileno is None and family in (socket.AF_INET, socket.AF_INET6):
                raise KeelpinNetworkBlockedError(_NETWORK_MESSAGE)
            _blocked_network()
        super().__init__(family, type, proto, fileno)
        if self.family != socket.AF_UNIX:
            self.close()
            _blocked_network()


def _guarded_socketpair(family=None, type=socket.SOCK_STREAM, proto=0):
    if family is None:
        family = socket.AF_UNIX
    if family != socket.AF_UNIX:
        _blocked_network()
    return _original_socketpair(family, type, proto)


def _emit(payload):
    print(MARKER + json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False), flush=True)


def main():
    global _loading_fixture
    with open(sys.argv[1], encoding="utf-8") as fh:
        cfg = json.load(fh)
    consumer_root = Path(cfg["consumer_root"]).resolve()
    fixture = Path(cfg["fixture_abs"]).resolve()
    os.chdir(consumer_root)
    for path in (consumer_root, consumer_root / "src"):
        if path.is_dir() and str(path) not in sys.path:
            sys.path.append(str(path))

    socket.socket = socket.SocketType = _GuardedSocket
    socket.socketpair = _guarded_socketpair
    for name in ("create_connection", "create_server", "getaddrinfo", "gethostbyname",
                 "gethostbyname_ex", "gethostbyaddr", "getfqdn"):
        setattr(socket, name, _blocked_network)
    urllib.request.urlopen = _blocked_network

    phase, kind = "load", "fixture_load_error"
    try:
        spec = importlib.util.spec_from_file_location("_keelpin_fixture_mod", fixture)
        if spec is None or spec.loader is None:
            raise ImportError("unable to create module spec")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        _loading_fixture = False
        fn = getattr(mod, cfg["entrypoint"])
        if _attempted_network:
            _blocked_network()
        phase, kind = "run", "runtime_exception"
        value = fn(copy.deepcopy(cfg["inputs"]))
        if _attempted_network:
            _blocked_network()
        phase, kind = "validate", "non_canonical_output"
        _emit({"phase": "done", "ok": True, "value": value})
    except Exception as exc:
        _emit({
            "phase": phase, "ok": False,
            "error_kind": "network_blocked" if _attempted_network or isinstance(exc, KeelpinNetworkBlockedError) else kind,
            "error_type": type(exc).__name__, "error_message": str(exc),
        })


if __name__ == "__main__":
    main()
"""


NODE_RUNNER_CODE = r"""
import { readFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { pathToFileURL } from 'node:url';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import tls from 'node:tls';
import dgram from 'node:dgram';
import dns from 'node:dns';

let attemptedNetwork = false;
const blocked = () => {
    attemptedNetwork = true;
    const error = new Error('Network access blocked by Keelpin');
    error.code = 'KEELPIN_NETWORK_BLOCKED';
    throw error;
};
globalThis.fetch = blocked;
if (typeof globalThis.WebSocket === 'function') globalThis.WebSocket = blocked;
net.connect = net.createConnection = net.Socket.prototype.connect = blocked;
net.Server.prototype.listen = blocked;
http.request = http.get = https.request = https.get = http2.connect = tls.connect = blocked;
dgram.createSocket = blocked;
for (const module of [dns, dns.promises, dns.Resolver.prototype, dns.promises.Resolver.prototype]) {
    for (let source = module; source && source !== Object.prototype; source = Object.getPrototypeOf(source)) {
        for (const key of Object.getOwnPropertyNames(source)) {
            if (/^(lookup|resolve|reverse|setServers|setLocalAddress)/.test(key) && typeof module[key] === 'function') {
                module[key] = blocked;
            }
        }
    }
}
syncBuiltinESMExports();

function jsonValue(value) {
    if (value === null || typeof value === 'boolean') return value;
    if (typeof value === 'string' &&
        !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(value)) return value;
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (Array.isArray(value)) {
        if (Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('Fixture observation must be plain JSON');
        return Array.from({length: value.length}, (_, index) => {
            const field = Object.getOwnPropertyDescriptor(value, index);
            if (!field?.enumerable || !('value' in field)) throw new TypeError('Fixture observation must be plain JSON');
            return jsonValue(field.value);
        });
    }
    if (value && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
        const out = Object.create(null);
        for (const key of Reflect.ownKeys(value)) {
            const field = Object.getOwnPropertyDescriptor(value, key);
            if (typeof key !== 'string' || !field.enumerable || !('value' in field)) {
                throw new TypeError('Fixture observation must be plain JSON');
            }
            out[jsonValue(key)] = jsonValue(field.value);
        }
        return out;
    }
    throw new TypeError('Fixture observation must be plain JSON');
}
const emit = payload => console.log('__KEELPIN_RESULT__:' + JSON.stringify(payload));
let errorKind = 'fixture_load_error';
try {
    const cfg = JSON.parse(readFileSync(process.argv[2], 'utf8'));
    const mod = await import(pathToFileURL(cfg.fixture_abs).href);
    const observe = mod[cfg.entrypoint] ?? mod.default?.[cfg.entrypoint];
    if (typeof observe !== 'function') throw new TypeError(`Missing fixture entrypoint ${cfg.entrypoint}`);
    errorKind = 'runtime_exception';
    const value = await observe(structuredClone(cfg.inputs));
    if (attemptedNetwork) blocked();
    errorKind = 'non_canonical_output';
    emit({ok: true, value: jsonValue(value)});
} catch (error) {
    emit({ok: false, error_kind: attemptedNetwork || error?.code === 'KEELPIN_NETWORK_BLOCKED' ? 'network_blocked' : errorKind,
          error_type: error?.name ?? 'Error', error_message: error?.message ?? String(error)});
}
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    probe = commands.add_parser("probe", help="inspect the selected interpreter or sandbox")
    probe.add_argument("runtime", choices=("python", "node", "bwrap"), nargs="?", default="python")
    probe.add_argument("--python")
    probe.add_argument("--node")
    probe.add_argument("--npm")
    wheel = commands.add_parser("check-wheel", help="check a wheel against the selected Python")
    wheel.add_argument("filename", type=Path)
    wheel.add_argument("--python")
    args = parser.parse_args(argv)
    try:
        if args.command == "check-wheel":
            ok, diagnostic = check_wheel_abi_compatibility(args.filename, inspect_python_runtime(args.python))
            print(json.dumps({"compatible": ok, "diagnostic": diagnostic}, sort_keys=True))
            return 0 if ok else 1
        if args.runtime == "node":
            result = inspect_node_runtime(args.node, args.npm)
        elif args.runtime == "bwrap":
            result = probe_bwrap()
        else:
            result = inspect_python_runtime(args.python)
        print(json.dumps(result, sort_keys=True))
        return 0
    except EditionError as exc:
        parser.exit(EXIT_EDITION_DENIED, f"{exc}\n")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
