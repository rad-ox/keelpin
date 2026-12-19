#!/bin/sh
set -eu

usage() {
	cat <<'EOF'
Usage: sh install.sh [--prefix DIR] [--no-skill] [--dry-run]
                     [--archive FILE --sha256 DIGEST]

Install Keelpin Free with Python 3.11+ (no package downloads).
With no archive, install from the checkout containing this script.
With --archive, use a Free .tar.gz and its SHA-256 digest from a trusted source
such as the official release's SHA256SUMS. No files are installed on mismatch.

  --prefix DIR       install into DIR/bin and DIR/share (default: ~/.local)
  --no-skill         omit the agent skill and its Copilot registration
  --dry-run          validate the inputs and show the plan without writing
  --help             show this help
EOF
}

bad_option() {
	printf 'keelpin install: %s\n' "$*" >&2
	exit 2
}

prefix=
archive=
digest=
dry=0
skill=1
while [ "$#" -gt 0 ]; do
	case $1 in
	--prefix|--archive|--sha256)
		[ "$#" -ge 2 ] || bad_option "$1 requires a value"
		case $2 in ''|--*) bad_option "$1 requires a value" ;; esac
		case $1 in
			--prefix) prefix=$2 ;;
			--archive) archive=$2 ;;
			--sha256) digest=$2 ;;
		esac
		shift ;;
	--no-skill) skill=0 ;;
	--dry-run) dry=1 ;;
	-h|--help) usage; exit 0 ;;
	*) bad_option "unknown option: $1" ;;
	esac
	shift
done

if { [ -n "$archive" ] && [ -z "$digest" ]; } ||
	{ [ -z "$archive" ] && [ -n "$digest" ]; }; then
	bad_option "--archive and --sha256 must be supplied together"
fi

skill_link=
if [ -z "$prefix" ] || [ "$skill" -eq 1 ]; then
	[ -n "${HOME:-}" ] || bad_option "set HOME or specify both --prefix and --no-skill"
fi
prefix=${prefix:-$HOME/.local}
if [ "$skill" -eq 1 ]; then
	skill_link=$HOME/.copilot/skills/keelpin
fi

here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null 2>&1 || bad_option "Python 3.11+ is required"
exec python3 -I -B - "$here" "$prefix" "$skill_link" "$dry" "$archive" "$digest" <<'PY'
import sys

if sys.version_info < (3, 11):
    sys.exit("keelpin install: Python 3.11+ is required")

import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile

source, prefix, skill_link, dry, archive, digest = sys.argv[1:]
source = Path(source)
prefix = Path(prefix).absolute()
share = prefix / "share" / "keelpin"
bin_link = prefix / "bin" / "keelpin"
links = [(bin_link, Path("../share/keelpin/scripts/keelpin"))]
if skill_link:
    links.append((Path(skill_link).absolute(), share))

launcher = PurePosixPath("scripts/keelpin")
files = {launcher, PurePosixPath("LICENSE"), PurePosixPath("LICENSE-BINARY"),
         PurePosixPath("EDITIONS.md")}
files.update(PurePosixPath("scripts", name + ".py") for name in (
    "keelpin", "keelpin_authoring", "keelpin_cli_cmds", "keelpin_compare", "keelpin_core",
    "keelpin_delete", "keelpin_discover", "keelpin_editions", "keelpin_evidence",
    "keelpin_exec", "keelpin_jcs", "keelpin_lock", "keelpin_native_locks", "keelpin_pr",
    "keelpin_removal", "keelpin_removal_plan", "keelpin_report", "keelpin_runtime",
    "keelpin_scheduler", "keelpin_staging",
))
trees = {"examples", "references", "schemas"} if skill_link else set()
if skill_link:
    files.add(PurePosixPath("SKILL.md"))


def install(entries, open_file):
    missing = files - entries.keys()
    if missing:
        raise ValueError("missing Free distribution files: " + ", ".join(map(str, sorted(missing))))
    for tree in sorted(trees):
        if not any(path.parts[0] == tree for path in entries):
            raise ValueError(f"missing Free skill content: {tree}/")
    if dry == "1":
        print(f"[dry-run] Install Keelpin Free into {share}")
        for link, target in links:
            print(f"[dry-run] Link {link} -> {target}")
        return

    for path in (share, *(link for link, _ in links)):
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"refusing to replace {path}; use a fresh destination")
    share.mkdir(parents=True)
    created_links = []
    try:
        for relative, item in sorted(entries.items()):
            target = share / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with open_file(item) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        (share / launcher).chmod(0o755)
        for link, target in links:
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
            created_links.append(link)
    except BaseException:
        for link in created_links:
            link.unlink()
        shutil.rmtree(share)
        raise
    print(f"Installed Keelpin Free: {bin_link}")


def local_entries():
    entries = {}
    skill_md_fallback = source / "skills" / "keelpin" / "SKILL.md"
    for rel in files:
        path = source / rel
        if rel == PurePosixPath("SKILL.md") and not path.exists() and skill_md_fallback.is_file():
            if any((source / parent).is_symlink() for parent in (PurePosixPath("skills"), PurePosixPath("skills/keelpin"), PurePosixPath("skills/keelpin/SKILL.md"))):
                raise ValueError("unexpected symlink: skills/keelpin/SKILL.md")
            entries[rel] = skill_md_fallback
            continue
        if any((source / parent).is_symlink() for parent in (rel, *rel.parents)):
            raise ValueError(f"unexpected symlink: {rel}")
        if path.is_file():
            entries[rel] = path
    for tree in sorted(trees):
        directory = source / tree
        if directory.is_symlink():
            raise ValueError(f"unexpected symlink: {tree}")
        for path in directory.rglob("*"):
            relative = PurePosixPath(path.relative_to(source))
            if any((source / parent).is_symlink() for parent in (relative, *relative.parents)):
                raise ValueError(f"unexpected symlink: {relative}")
            if path.is_file():
                entries[relative] = path
    return entries


def archive_entries(bundle):
    members = [(PurePosixPath(item.name), item) for item in bundle]
    roots = {path.parents[1] for path, _ in members
             if path.parts[-2:] == launcher.parts and len(path.parts) <= 3
             and not path.is_absolute() and ".." not in path.parts}
    if len(roots) != 1:
        raise ValueError("expected one Free archive root containing scripts/keelpin")
    root = roots.pop()
    entries = {}
    nested_skill_md = None
    for path, item in members:
        if not path.is_relative_to(root):
            continue
        relative = path.relative_to(root)
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            continue
        if relative == PurePosixPath("skills/keelpin/SKILL.md") and item.isreg():
            nested_skill_md = item
            continue
        selected = relative in files or relative.parts[0] in trees
        if not selected or (item.isdir() and relative not in files):
            continue
        if not item.isreg() or relative in entries:
            raise ValueError(f"invalid or duplicate archive entry: {relative}")
        entries[relative] = item
    if PurePosixPath("SKILL.md") in files and PurePosixPath("SKILL.md") not in entries and nested_skill_md is not None:
        entries[PurePosixPath("SKILL.md")] = nested_skill_md
    return entries


try:
    if archive:
        if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
            raise ValueError("--sha256 must be a 64-digit hexadecimal SHA-256 digest")
        with open(archive, "rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest.lower():
                raise ValueError("archive SHA-256 mismatch")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r:gz") as bundle:
                install(archive_entries(bundle), bundle.extractfile)
    else:
        install(local_entries(), lambda path: path.open("rb"))
except (OSError, ValueError, tarfile.TarError, EOFError) as error:
    sys.exit(f"keelpin install: {error}")
PY
