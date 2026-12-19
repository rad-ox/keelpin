#!/usr/bin/env python3
"""Isolated C-ABI shared-library SDK discovery pilot (outside keelpin.lock/1).

Builds three self-contained offline C shared libraries (1.0.0 base, 1.1.0
compatible, 1.1.1 silent rounding shift) and demonstrates:
  1. Full SDK tree (include/ + lib/) digest binding
  2. Runtime-loaded `.so` identity verification via dladdr() + SHA-256
  3. Fail-closed `non verificato` (`runtime_library_identity_mismatch`) when
     the process loads a different library than the staged candidate SDK
  4. `preservato` (1.0.0 -> 1.1.0) and `modificato` (1.0.0 -> 1.1.1)
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

AUTHORITY = {"owner_decision": None, "action_authority": "none"}

HEADER_C = """\
#ifndef MOCK_SDK_H
#define MOCK_SDK_H
#include <stdint.h>
int32_t mock_sdk_abi_version(void);
int32_t mock_sdk_quantize_half_up(int32_t milli_value);
#endif
"""

LIB_SOURCE_TMPL = """\
#include "mock_sdk.h"
int32_t mock_sdk_abi_version(void) {{ return {abi}; }}
int32_t mock_sdk_quantize_half_up(int32_t milli_value) {{
    {body}
}}
"""

CONSUMER_C = """\
#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include "mock_sdk.h"

int main(void) {
    Dl_info info;
    if (dladdr((void*)&mock_sdk_quantize_half_up, &info) == 0 || !info.dli_fname) {
        fprintf(stderr, "dladdr_failed\\n");
        return 3;
    }
    char resolved[PATH_MAX];
    const char *path = realpath(info.dli_fname, resolved) ? resolved : info.dli_fname;
    int32_t abi = mock_sdk_abi_version();
    int32_t q15 = mock_sdk_quantize_half_up(1500);
    int32_t q25 = mock_sdk_quantize_half_up(2500);
    printf("{\\"loaded_lib\\":\\"%s\\",\\"abi\\":%d,\\"q15\\":%d,\\"q25\\":%d}\\n", path, abi, q15, q25);
    return 0;
}
"""


def _sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def _hash_sdk_tree(sdk_dir: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in sdk_dir.rglob("*") if p.is_file() and not p.is_symlink()):
        h.update(path.relative_to(sdk_dir).as_posix().encode("utf-8") + b"\x00")
        with path.open("rb") as stream:
            h.update(hashlib.file_digest(stream, "sha256").digest())
    return "sha256:" + h.hexdigest()


def _build_sdk(cc: str, sdk_dir: Path, *, version: str, abi: int, body: str) -> dict:
    inc = sdk_dir / "include"
    lib = sdk_dir / "lib"
    inc.mkdir(parents=True, exist_ok=True)
    lib.mkdir(parents=True, exist_ok=True)
    (inc / "mock_sdk.h").write_text(HEADER_C, encoding="utf-8")
    src = sdk_dir / "mock_sdk.c"
    src.write_text(LIB_SOURCE_TMPL.format(abi=abi, body=body), encoding="utf-8")
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    lib_path = lib / f"libmock_sdk{ext}"
    cmd = [cc, "-shared", "-fPIC", "-O2", f"-I{inc}", "-o", str(lib_path), str(src)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    src.unlink()
    return {
        "version": version,
        "sdk_dir": sdk_dir,
        "lib_path": lib_path.resolve(),
        "lib_sha256": _sha256_file(lib_path),
        "sdk_tree_sha256": _hash_sdk_tree(sdk_dir),
    }


def run_consumer_against_sdk(cc: str, work: Path, sdk: dict, *, override_ld_path: Path | None = None) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    c_file = work / "consumer.c"
    c_file.write_text(CONSUMER_C, encoding="utf-8")
    exe = work / "consumer"
    rpath_flag = f"-Wl,-rpath,{sdk['sdk_dir'] / 'lib'}"
    cmd = [
        cc, "-O2", f"-I{sdk['sdk_dir'] / 'include'}", f"-L{sdk['sdk_dir'] / 'lib'}",
        rpath_flag, str(c_file), "-lmock_sdk", "-ldl", "-o", str(exe),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C", "TZ": "UTC"}
    if override_ld_path is not None:
        env["LD_LIBRARY_PATH"] = str(override_ld_path)
    proc = subprocess.run([str(exe)], env=env, capture_output=True, text=True, check=True, timeout=30)
    obs = json.loads(proc.stdout)
    loaded_path = Path(obs["loaded_lib"]).resolve()
    loaded_sha = _sha256_file(loaded_path)
    identity_ok = loaded_path == sdk["lib_path"] and loaded_sha == sdk["lib_sha256"]
    return {
        "expected_lib_sha256": sdk["lib_sha256"],
        "loaded_lib_sha256": loaded_sha,
        "runtime_identity_verified": identity_ok,
        "observed": {"abi": obs["abi"], "q15": obs["q15"], "q25": obs["q25"]},
    }


def classify_pair(base_obs: dict, cand_obs: dict, expected: dict) -> dict:
    if not base_obs["runtime_identity_verified"] or not cand_obs["runtime_identity_verified"]:
        return {"status": "non verificato", "reason": "runtime_library_identity_mismatch"}
    base_holds = base_obs["observed"] == expected
    cand_holds = cand_obs["observed"] == expected
    if not base_holds and not cand_holds and base_obs["observed"] == cand_obs["observed"]:
        return {"status": "non verificato", "reason": "baseline_not_demonstrated"}
    if base_holds and cand_holds:
        return {"status": "preservato", "reason": "property_preserved"}
    return {"status": "modificato", "reason": "property_regressed"}


def main() -> int:
    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        raise SystemExit("C compiler (cc/gcc) required for c-abi-pilot")
    expected = {"abi": 1, "q15": 2, "q25": 3}
    half_up = "return (milli_value + 500) / 1000;"
    half_even = "int32_t q = milli_value / 1000; int32_t r = milli_value % 1000; return (r > 500 || (r == 500 && (q & 1))) ? q + 1 : q;"

    with TemporaryDirectory(prefix="keelpin-c-abi-pilot-") as td:
        root = Path(td)
        sdk_100 = _build_sdk(cc, root / "sdk-1.0.0", version="1.0.0", abi=1, body=half_up)
        sdk_110 = _build_sdk(cc, root / "sdk-1.1.0", version="1.1.0", abi=1, body=half_up)
        sdk_111 = _build_sdk(cc, root / "sdk-1.1.1", version="1.1.1", abi=1, body=half_even)

        obs_100 = run_consumer_against_sdk(cc, root / "run-100", sdk_100)
        obs_110 = run_consumer_against_sdk(cc, root / "run-110", sdk_110)
        obs_111 = run_consumer_against_sdk(cc, root / "run-111", sdk_111)
        # Simulate accidental system/LD_LIBRARY_PATH hijacking (loading 1.0.0 instead of 1.1.1):
        obs_hijack = run_consumer_against_sdk(cc, root / "run-hijack", sdk_111, override_ld_path=sdk_100["sdk_dir"] / "lib")

        report = {
            "schema": "keelpin.c-abi-pilot/1",
            "scope": "tested_cases",
            "platform": f"{sys.platform}-{platform.machine()}",
            "preserved_bump": {
                "from": "1.0.0", "to": "1.1.0",
                **classify_pair(obs_100, obs_110, expected),
                "base": obs_100, "candidate": obs_110,
            },
            "regression_bump": {
                "from": "1.0.0", "to": "1.1.1",
                **classify_pair(obs_100, obs_111, expected),
                "base": obs_100, "candidate": obs_111,
            },
            "hijacked_runtime_lib": {
                "from": "1.0.0", "to": "1.1.1 (hijacked by 1.0.0)",
                **classify_pair(obs_100, obs_hijack, expected),
                "base": obs_100, "candidate": obs_hijack,
            },
            "limitations": [
                "Discovery pilot outside keelpin.lock/1 v1 schemas; requires POSIX dladdr().",
            ],
            **AUTHORITY,
        }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
