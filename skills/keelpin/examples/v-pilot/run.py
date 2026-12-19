#!/usr/bin/env python3
"""Run offline V proof-of-concept lanes, including the real V 0.5.3->0.5.4 LSan
compiler workaround matrix (#33658, #33697, #35004) with full vlib + C toolchain binding.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SELECTORS = {"present": ["-d", "compatibility_workaround"], "absent": []}
AUTHORITY = {"owner_decision": None, "action_authority": "none"}

WORKAROUND_PROBES = (
    {
        "id": "vlang-v-33658",
        "issue": "vlang/v#33658",
        "source": "v33658_result_defer.v",
        "present_flags": ["-d", "workaround_33658"],
        "expected_stdout": "v33658:ok",
        "description": "Narrow-scalar !bool Result unwrap beside defer under -gc none LSan",
    },
    {
        "id": "vlang-v-33697",
        "issue": "vlang/v#33697",
        "source": "v33697_fixed_array_generic.v",
        "present_flags": ["-d", "workaround_33697"],
        "expected_stdout": "v33697:ok",
        "description": "Fixed array [4]u8 embedded by value in generic struct under -gc none LSan",
    },
    {
        "id": "vlang-v-35004",
        "issue": "vlang/v#35004",
        "source": "v35004_spawn_local_addr.v",
        "present_flags": ["-d", "workaround_35004"],
        "expected_stdout": "v35004:ok",
        "description": "&local passed to spawn silently memdup-promoted without free under -gc none LSan",
    },
)


def command(argv, cwd, env, *, accepted=(0,)):
    result = subprocess.run(argv, cwd=cwd, env=env, text=True, capture_output=True, timeout=90)
    if result.returncode not in accepted:
        raise ValueError(f"{' '.join(map(str, argv))}: exit {result.returncode}\n{result.stderr}{result.stdout}")
    return result


def isolated(root):
    paths = {key: root / name for key, name in {
        "HOME": "home", "TMPDIR": "tmp", "VTMP": "vtmp", "VMODULES": "modules",
        "XDG_CACHE_HOME": "cache",
    }.items()}
    for directory in paths.values():
        directory.mkdir(parents=True, exist_ok=True)
    return {**{key: str(value) for key, value in paths.items()},
            "PATH": os.environ["PATH"], "LC_ALL": "C", "TZ": "UTC",
            "V_C_ERROR_BUG_REPORT_DISABLED": "1", "GIT_CONFIG_NOSYSTEM": "1"}


def _hash_tree(root: Path, subdirs: tuple[str, ...]) -> str:
    h = hashlib.sha256()
    count = 0
    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            raise ValueError(f"missing required vlib directory: {base}")
        for path in sorted(p for p in base.rglob("*") if p.is_file() and not p.is_symlink()):
            rel = path.relative_to(root).as_posix().encode("utf-8")
            h.update(rel + b"\x00")
            with path.open("rb") as stream:
                h.update(hashlib.file_digest(stream, "sha256").digest())
            count += 1
    if count == 0:
        raise ValueError(f"empty vlib tree under {root}")
    return f"sha256:{h.hexdigest()}"


VERSION_RE = re.compile(r"V (\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\s+.+)?")


def parse_v_release(version_line: str) -> str:
    match = VERSION_RE.fullmatch(version_line.strip())
    if match is None:
        raise ValueError(f"unrecognized compiler version: {version_line!r}")
    return match[1]


def compiler_metadata(binary: Path, cwd: Path, env: dict[str, str], *, cc_name: str = "gcc") -> dict:
    version = command([binary, "version"], cwd, env).stdout.strip()
    release = parse_v_release(version)
    with binary.open("rb") as stream:
        digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    vlib_dir = binary.parent / "vlib"
    if not vlib_dir.is_dir():
        raise ValueError(f"cannot bind vlib beside compiler binary: {binary}")
    vlib_sha = _hash_tree(vlib_dir, ("builtin", "os"))
    cc_path_raw = shutil.which(cc_name) or shutil.which("cc")
    if cc_path_raw is None:
        raise ValueError(f"C compiler not found on PATH: {cc_name}")
    cc_path = Path(cc_path_raw).resolve()
    cc_ver = command([cc_path, "--version"], cwd, env).stdout.splitlines()[0].strip()
    with cc_path.open("rb") as stream:
        cc_sha = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "version": version,
        "release": release,
        "binary_sha256": digest,
        "vlib_core_sha256": vlib_sha,
        "c_compiler": {"name": cc_path.name, "version_line": cc_ver, "binary_sha256": cc_sha},
        "platform": f"{sys.platform}-{platform.machine()}",
    }


def build_and_run(compiler, source, cwd, env, flags=()):
    shutil.copyfile(HERE / source, cwd / source)
    program = cwd / "consumer"
    command([compiler, "-nocache", "-cc", "cc", *flags, "-o", program, source], cwd, env)
    result = command([program], cwd, env, accepted=(0, 42))
    return {"exit": result.returncode, "stdout": result.stdout.strip()}


def compare(compiler, scratch, compiler_pin):
    upstream = scratch / "library"
    env = isolated(upstream)
    source = upstream / "wire.v"
    command(["git", "init", "-q", "--object-format=sha1"], upstream, env)
    (upstream / "v.mod").write_text("Module {\n\tname: 'pilotwire'\n}\n", encoding="utf-8")
    observations = {}
    for side, expression in (("base", "path"), ("candidate", "path.trim_right('/')")):
        source.write_text(
            f"module pilotwire\n\npub fn canonical_path(path string) string {{\n\treturn {expression}\n}}\n",
            encoding="utf-8")
        command(["git", "add", "v.mod", "wire.v"], upstream, env)
        commit_env = env | dict.fromkeys(("GIT_AUTHOR_DATE", "GIT_COMMITTER_DATE"), "2026-01-01T00:00:00Z")
        command(["git", "-c", "user.name=Keelpin V Fixture", "-c", "user.email=keelpin@example.invalid",
                 "commit", "-qm", side], upstream, commit_env)
        sha = command(["git", "rev-parse", "HEAD"], upstream, env).stdout.strip()
        cell = scratch / side
        cell_env = isolated(cell)
        module = Path(cell_env["VMODULES"]) / "pilotwire"
        command(["git", "clone", "-q", "--no-local", "--no-checkout", upstream, module], cell, cell_env)
        command(["git", "checkout", "-q", "--detach", sha], module, cell_env)
        if command(["git", "rev-parse", "HEAD"], module, cell_env).stdout.strip() != sha:
            raise ValueError(f"{side}: module checkout does not match its pin")
        observations[side] = {"module_commit": sha,
                              **build_and_run(compiler, "wire_consumer.v", cell, cell_env)}
    if (observations["base"]["exit"], observations["base"]["stdout"],
        observations["candidate"]["exit"], observations["candidate"]["stdout"]) != (
            0, "/accounts/", 42, "/accounts"):
        raise ValueError(f"expected property to pass at old SHA and fail at new SHA: {observations}")
    return {"schema": "keelpin.v-pilot.compare/1", "status": "modificato", "scope": "tested_cases",
            "compiler": compiler_pin, "property": "Preserve the signed wire path's trailing slash",
            "observations": observations, **AUTHORITY}


def delete_check(compilers, pins, scratch):
    matrix = []
    for (index, compiler), selector in itertools.product(enumerate(compilers), SELECTORS):
        cell = scratch / f"compiler-{index}-{selector}"
        observed = build_and_run(compiler, "trim_consumer.v", cell, isolated(cell), SELECTORS[selector])
        matrix.append({"compiler": pins[index]["version"], "workaround": selector, **observed})
    return {"schema": "keelpin.v-pilot.delete-check/1", "scope": "tested_cases",
            "compilers": pins, "property": "Strip edge whitespace and preserve the label",
            "matrix": matrix, "removable_on_tested_matrix": all(row["exit"] == 0 for row in matrix),
            **AUTHORITY}


def _run_lsan_cell(compiler: Path, probe: dict, mode: str, cell_dir: Path, cc_name: str) -> dict:
    env = isolated(cell_dir)
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"
    env["LSAN_OPTIONS"] = "exitcode=23:print_suppressions=0"
    src_dst = cell_dir / probe["source"]
    shutil.copyfile(HERE / probe["source"], src_dst)
    binary = cell_dir / "probe_bin"
    extra = probe["present_flags"] if mode == "present" else []
    build_cmd = [
        str(compiler), "-nocache", "-gc", "none", "-g", "-cc", cc_name,
        "-cflags", "-O0 -fno-omit-frame-pointer -fsanitize=address,leak,undefined",
        *extra, "-o", str(binary), str(src_dst),
    ]
    comp = subprocess.run(build_cmd, cwd=cell_dir, env=env, text=True, capture_output=True, timeout=90)
    if comp.returncode != 0:
        return {
            "mode": mode, "compiled": False, "exit_code": comp.returncode,
            "lsan_leak": False, "passed": False, "stdout": "",
            "error_tail": (comp.stderr or comp.stdout).strip()[-240:],
        }
    run = subprocess.run([str(binary)], cwd=cell_dir, env=env, text=True, capture_output=True, timeout=60)
    stderr = run.stderr.strip()
    stdout = run.stdout.strip()
    lsan_leak = run.returncode == 23 or "LeakSanitizer: detected memory leaks" in stderr
    passed = run.returncode == 0 and stdout == probe["expected_stdout"] and not lsan_leak
    tail = "" if passed else stderr.replace(str(cell_dir), "<scratch>").replace(str(ROOT), "<repo>")[-240:]
    return {
        "mode": mode, "compiled": True, "exit_code": run.returncode,
        "lsan_leak": lsan_leak, "passed": passed, "stdout": stdout,
        "error_tail": tail,
    }


def classify_workaround_cells(cells: list[dict], expected_compilers: list[str]) -> dict:
    """Fail-closed 23-DELETE matrix classification over (compiler x {present, absent})."""
    by_key = {(c["compiler"], c["mode"]): c for c in cells}
    expected_keys = {(ver, mode) for ver in expected_compilers for mode in ("present", "absent")}
    if by_key.keys() != expected_keys or len(cells) != len(expected_keys):
        return {"status": "non_verificato", "reason": "incomplete_matrix", "removable_on_tested_matrix": False}
    for ver in expected_compilers:
        present = by_key[(ver, "present")]
        if not present.get("compiled") or not present.get("passed"):
            return {
                "status": "non_verificato",
                "reason": "baseline_not_demonstrated",
                "failed_baseline_compiler": ver,
                "removable_on_tested_matrix": False,
            }
    failing_absent = [ver for ver in expected_compilers if not by_key[(ver, "absent")].get("passed")]
    if failing_absent:
        return {
            "status": "still_needed",
            "reason": "workaround_required_on_supported_compiler",
            "required_by_compilers": failing_absent,
            "removable_on_tested_matrix": False,
        }
    return {
        "status": "removable_on_tested_matrix",
        "reason": "all_tested_compilers_pass_present_and_absent",
        "removable_on_tested_matrix": True,
    }


def workaround_matrix(compilers: list[Path], pins: list[dict], scratch: Path, *, cc_name: str = "gcc") -> dict:
    compiler_versions = [p["version"] for p in pins]
    results = []
    for probe in WORKAROUND_PROBES:
        cells = []
        for idx, compiler in enumerate(compilers):
            for mode in ("present", "absent"):
                cell_dir = scratch / f"wa-{probe['id']}-{idx}-{mode}"
                obs = _run_lsan_cell(compiler, probe, mode, cell_dir, cc_name)
                cells.append({"compiler": pins[idx]["version"], **obs})
        verdict = classify_workaround_cells(cells, compiler_versions)
        results.append({
            "id": probe["id"],
            "issue": probe["issue"],
            "description": probe["description"],
            "cells": cells,
            **verdict,
        })
    return {
        "schema": "keelpin.v-pilot.workaround-matrix/1",
        "scope": "tested_cases",
        "gc_mode": "none",
        "sanitizer": "address,leak,undefined (LSAN_OPTIONS=exitcode=23)",
        "compilers": pins,
        "workarounds": results,
        "limitations": [
            "Pilot report outside native keelpin.lock/1 schemas; does not bind OS libc/kernel image.",
            "removable_on_tested_matrix covers listed compilers only and never authorizes deletion.",
        ],
        **AUTHORITY,
    }


def verify_delete_report(report, expected_compilers):
    if (report["schema"] != "keelpin.v-pilot.delete-check/1" or report["scope"] != "tested_cases"
            or {key: report[key] for key in AUTHORITY} != AUTHORITY
            or report["compilers"] != expected_compilers):
        raise ValueError("wrong schema, scope, authority, or compiler pins")
    expected = {(pin["version"], mode): f"{mode}:ready"
                for pin, mode in itertools.product(expected_compilers, SELECTORS)}
    for row in report["matrix"]:
        key = (row["compiler"], row["workaround"])
        if key not in expected or row["exit"] != 0 or row["stdout"] != expected.pop(key):
            raise ValueError(f"duplicate, unexpected, or non-passing cell: {row}")
    if expected or report["removable_on_tested_matrix"] is not True:
        raise ValueError("incomplete passing matrix")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--v", default="v", help="V compiler for compare and first delete-check row")
    parser.add_argument("--second-v", help="different V compiler version for two-compiler delete-check matrix")
    parser.add_argument("--cc", default="gcc", help="C compiler used for LSan probes (default: gcc)")
    parser.add_argument("--workarounds-only", action="store_true",
                        help="run Lane C real compiler workaround LSan matrix (#33658/#33697/#35004) only")
    args = parser.parse_args()
    if not args.workarounds_only and not args.second_v:
        parser.error("--second-v is required unless --workarounds-only is set")

    names = [args.v] + ([args.second_v] if args.second_v else [])
    compilers = []
    for name in names:
        compiler = shutil.which(name)
        if compiler is None:
            parser.error(f"executable not found: {name}")
        compilers.append(Path(compiler).resolve())

    with TemporaryDirectory(prefix=".v-pilot-", dir=ROOT) as tmp:
        scratch = Path(tmp)
        env = isolated(scratch / "toolchain")
        pins = [compiler_metadata(compiler, scratch, env, cc_name=args.cc) for compiler in compilers]
        if len(compilers) > 1 and len({pin["release"] for pin in pins}) != len(compilers):
            parser.error("multi-compiler delete-check requires different V compiler versions")

        payload: dict = {}
        if not args.workarounds_only:
            payload["compare"] = compare(compilers[0], scratch, pins[0])
            matrix = delete_check(compilers, pins, scratch)
            verify_delete_report(matrix, pins)
            payload["delete_check"] = matrix
        payload["workaround_matrix"] = workaround_matrix(compilers, pins, scratch, cc_name=args.cc)
        receipt = json.dumps(payload, indent=2)
    print(receipt)


if __name__ == "__main__":
    main()
