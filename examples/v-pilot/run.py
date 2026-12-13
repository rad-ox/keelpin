#!/usr/bin/env python3
"""Run two offline V proof-of-concept lanes, without Keelpin's native adapters."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SELECTORS = {"present": ["-d", "compatibility_workaround"], "absent": []}
AUTHORITY = {"owner_decision": None, "action_authority": "none"}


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
        directory.mkdir(parents=True)
    return {**{key: str(value) for key, value in paths.items()},
            "PATH": os.environ["PATH"], "LC_ALL": "C", "TZ": "UTC",
            "V_C_ERROR_BUG_REPORT_DISABLED": "1", "GIT_CONFIG_NOSYSTEM": "1"}


def compiler_metadata(binary, cwd, env):
    version = command([binary, "version"], cwd, env).stdout.strip()
    match = re.fullmatch(r"V (\d+\.\d+\.\d+)(?:\s+.+)?", version)
    if match is None:
        raise ValueError(f"unrecognized compiler version: {version!r}")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"version": version, "release": match[1], "binary_sha256": digest}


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
    parser.add_argument("--second-v", required=True, help="different V compiler version for delete-check")
    args = parser.parse_args()
    compilers = []
    for name in (args.v, args.second_v):
        compiler = shutil.which(name)
        if compiler is None:
            parser.error(f"executable not found: {name}")
        compilers.append(Path(compiler).resolve())
    with TemporaryDirectory(prefix=".v-pilot-", dir=ROOT) as tmp:
        scratch = Path(tmp)
        env = isolated(scratch / "toolchain")
        pins = [compiler_metadata(compiler, scratch, env) for compiler in compilers]
        if len({pin["release"] for pin in pins}) != len(compilers):
            parser.error("delete-check requires different V compiler versions")
        comparison = compare(compilers[0], scratch, pins[0])
        matrix = delete_check(compilers, pins, scratch)
        receipt = json.dumps({"compare": comparison, "delete_check": matrix}, indent=2)
        verify_delete_report(json.loads(receipt)["delete_check"], pins)
    print(receipt)


if __name__ == "__main__":
    main()
