#!/usr/bin/env python3
"""Build or verify deterministic, offline npm fixture tarballs (Python 3.11+)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTIONS = (Path("evals/fixtures/node"), Path("examples/node-npm-upgrade"))


def build_tarball(pkg_dir: Path) -> tuple[str, bytes]:
    files = sorted(pkg_dir.rglob("*"), key=lambda path: path.relative_to(pkg_dir).as_posix())
    for path in files:
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"unsupported package entry: {path}")
    manifest = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
    name, version = manifest["name"], manifest["version"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) or not re.fullmatch(
        r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?", version
    ):
        raise ValueError(f"invalid unscoped package name or version: {pkg_dir}")

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for path in files:
                if not path.is_file():
                    continue
                data = path.read_bytes()
                info = tarfile.TarInfo(f"package/{path.relative_to(pkg_dir).as_posix()}")
                info.size = len(data)
                info.mode = 0o644
                info.mtime = info.uid = info.gid = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))
    return f"{name}-{version}.tgz", buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Keelpin repo root")
    parser.add_argument("--check", action="store_true", help="verify tarballs match source bit-for-bit")
    args = parser.parse_args(argv)
    root = args.root.resolve()

    artifacts: dict[Path, bytes] = {}
    try:
        for collection in COLLECTIONS:
            for manifest in sorted((root / collection / "packages").glob("*/package.json")):
                if manifest.parent.is_symlink():
                    raise ValueError(f"unsupported package symlink: {manifest.parent}")
                filename, data = build_tarball(manifest.parent)
                dest = collection / "tarballs" / filename
                if dest in artifacts:
                    raise ValueError(f"duplicate tarball target: {dest}")
                artifacts[dest] = data
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not artifacts:
        print("error: no fixture package manifests found", file=sys.stderr)
        return 2

    mismatch = False
    for dest, data in sorted(artifacts.items()):
        target = root / dest
        if args.check:
            if not target.is_file() or target.read_bytes() != data:
                print(f"MISMATCH: missing or changed tarball: {dest}", file=sys.stderr)
                mismatch = True
                continue
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        status = "OK   " if args.check else "BUILT"
        print(f"{status} {dest} sha256:{hashlib.sha256(data).hexdigest()}")

    if args.check:
        for collection in COLLECTIONS:
            for target in sorted((root / collection / "tarballs").glob("*.tgz")):
                dest = target.relative_to(root)
                if dest not in artifacts:
                    print(f"MISMATCH: unexpected tarball: {dest}", file=sys.stderr)
                    mismatch = True
    return int(mismatch)


if __name__ == "__main__":
    raise SystemExit(main())
