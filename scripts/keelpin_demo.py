#!/usr/bin/env python3
"""Replay four offline dependency bumps against checked-in behavior locks."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
CASES = (
    ("Python/pip", "python-pip-upgrade", "wheelhouse", "invoice-calc"),
    ("Node/npm", "node-npm-upgrade", "tarballs", "taxround"),
)


def snapshot() -> dict:
    entries = {}
    for path in (EXAMPLES, *sorted(EXAMPLES.rglob("*"))):
        st = path.lstat()
        if path.is_symlink():
            contents = path.readlink()
        elif path.is_file():
            contents = hashlib.sha256(path.read_bytes()).digest()
        else:
            contents = None
        entries[path.relative_to(EXAMPLES)] = (st.st_mode, st.st_mtime_ns, contents)
    return entries


def compare_cases(case: tuple[str, str, str, str], work: Path) -> list[str]:
    label, example, artifact_dir, name = case
    repo = EXAMPLES / example
    env = os.environ | {key: str(work) for key in ("TMPDIR", "TEMP", "TMP")}
    rows = []
    for candidate, status, change, exit_code in (
        ("1.0.1", "modificato", "regression", 2),
        ("1.0.2", "preservato", "none", 0),
    ):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/keelpin"), "compare",
             "--repo", str(repo), "--lock", "behavior.lock.json", "--find-links", str(repo / artifact_dir),
             "--base-version", "1.0.0", "--candidate-version", candidate,
             "--cache-dir", str(work / "cache"), "--format", "json"],
            cwd=ROOT, env=env, text=True, encoding="utf-8", capture_output=True, timeout=15,
        )
        report = json.loads(result.stdout) if result.stdout else {}
        cells = [(cell["status"], cell["change_kind"]) for cell in report.get("matrix", [])]
        scope = report.get("scope", {})
        if (
            result.returncode != exit_code
            or report.get("summary", {}).get("overall_status") != status
            or not cells or set(cells) != {(status, change)}
            or report.get("owner_decision", "") is not None
            or report.get("action_authority") != "none"
            or (scope.get("dependency"), scope.get("base_version"), scope.get("candidate_version"))
            != (name, "1.0.0", candidate)
        ):
            raise ValueError(f"{name} {candidate}: unexpected exit {result.returncode} or report: "
                             f"{result.stderr or result.stdout}")
        rows.append(f"| {label} | `{name}` 1.0.0 → {candidate} | `{status}` | "
                    f"{change if change != 'none' else '—'} | {exit_code} | `null` |")
    return rows


def main() -> int:
    argparse.ArgumentParser(description=__doc__, allow_abbrev=False).parse_args()
    try:
        before = snapshot()
        try:
            with TemporaryDirectory(prefix=".keelpin-demo-", dir=ROOT) as temp:
                work = Path(temp)
                with ThreadPoolExecutor(max_workers=len(CASES)) as pool:
                    reports = list(pool.map(lambda case: compare_cases(case, work), CASES))
        finally:
            if snapshot() != before:
                raise ValueError("examples/ changed during the demo")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"Demo failed: {exc}", file=sys.stderr)
        return 1

    print("### Keelpin offline demo\n")
    print("| Adapter | Upgrade | Result | Change | Exit | Owner decision |")
    print("| --- | --- | --- | --- | ---: | --- |")
    for rows in reports:
        print("\n".join(rows))
    print("\n`owner_decision: null` throughout. Temporary cache removed; `examples/` unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
