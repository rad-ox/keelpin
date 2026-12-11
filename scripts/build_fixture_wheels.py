#!/usr/bin/env python3
"""Deterministic pure-Python PEP 427 wheel builder for Keelpin fixtures & examples.

Builds reproducible .whl archives using Python stdlib only (fixed ZIP timestamps,
sorted entries, PEP 427 RECORD with SHA-256 digests). Zero network access.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
import tomllib
import zipfile
from pathlib import Path

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
ROOT = Path(__file__).resolve().parents[1]


def _b64_sha256(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_wheel_bytes(pkg_dir: Path) -> tuple[str, bytes]:
    pyproject = pkg_dir / "pyproject.toml"
    meta = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    dist_name = meta["name"]
    version = meta["version"]
    norm_dist = dist_name.replace("-", "_")
    wheel_filename = f"{norm_dist}-{version}-py3-none-any.whl"
    dist_info = f"{norm_dist}-{version}.dist-info"

    entries: list[tuple[str, bytes]] = []
    for path in sorted(pkg_dir.rglob("*.py")):
        rel = path.relative_to(pkg_dir).as_posix()
        entries.append((rel, path.read_bytes()))

    metadata_text = (
        f"Metadata-Version: 2.1\n"
        f"Name: {dist_name}\n"
        f"Version: {version}\n"
        f"Summary: {meta.get('description', 'Keelpin hermetic fixture package')}\n"
        f"Requires-Python: {meta.get('requires-python', '>=3.11')}\n"
    ).encode("utf-8")
    wheel_text = (
        "Wheel-Version: 1.0\n"
        "Generator: keelpin-build-fixture-wheels\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")

    entries.append((f"{dist_info}/METADATA", metadata_text))
    entries.append((f"{dist_info}/WHEEL", wheel_text))
    entries.sort(key=lambda item: item[0])

    record_lines = [f"{name},{_b64_sha256(data)},{len(data)}" for name, data in entries]
    record_path = f"{dist_info}/RECORD"
    record_lines.append(f"{record_path},,")
    record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")
    entries.append((record_path, record_bytes))

    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, data in entries:
            zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
    return wheel_filename, buf.getvalue()


def iter_package_targets(root: Path) -> list[tuple[Path, Path]]:
    targets: list[tuple[Path, Path]] = []
    corpus_pkgs = root / "evals" / "fixtures" / "packages"
    corpus_wh = root / "evals" / "fixtures" / "wheelhouse"
    if corpus_pkgs.is_dir():
        for pyproject in sorted(corpus_pkgs.rglob("pyproject.toml")):
            targets.append((pyproject.parent, corpus_wh))

    example_pkgs = root / "examples" / "python-pip-upgrade" / "packages"
    example_wh = root / "examples" / "python-pip-upgrade" / "wheelhouse"
    if example_pkgs.is_dir():
        for pyproject in sorted(example_pkgs.rglob("pyproject.toml")):
            targets.append((pyproject.parent, example_wh))
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify deterministic pure-Python fixture/example wheels."
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="keelpin repo root")
    parser.add_argument("--check", action="store_true", help="verify existing wheels match source bit-for-bit")
    args = parser.parse_args(argv)

    targets = iter_package_targets(args.root.resolve())
    if not targets:
        sys.stderr.write("error: no fixture package pyproject.toml directories found\n")
        return 2

    mismatches: list[str] = []
    for pkg_dir, out_dir in targets:
        filename, data = build_wheel_bytes(pkg_dir)
        dest = out_dir / filename
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        if args.check:
            if not dest.is_file():
                mismatches.append(f"missing wheel: {dest.relative_to(args.root.resolve())}")
            elif dest.read_bytes() != data:
                mismatches.append(f"non-matching wheel bytes: {dest.relative_to(args.root.resolve())}")
            else:
                sys.stdout.write(f"OK   {dest.relative_to(args.root.resolve())} {digest}\n")
        else:
            out_dir.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            sys.stdout.write(f"BUILT {dest.relative_to(args.root.resolve())} {digest}\n")

    if mismatches:
        for m in mismatches:
            sys.stderr.write(f"MISMATCH: {m}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
