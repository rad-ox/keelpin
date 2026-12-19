#!/usr/bin/env python3
"""Stdlib-only package validator for the Keelpin skill repository.

Checks YAML frontmatter, folder-matching name, description budget, SKILL.md line
budget, normalized relative links (no duplicates, escapes, or symlinks), zero
leaked local filesystem paths, stdlib-only imports in scripts/*.py, --help exits,
and schema validity of examples/.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import keelpin  # noqa: E402

NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,63}$")
MD_LINK_RE = re.compile(r"(?<!!)\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(([^)]+)\)")
ABS_PATH_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_.:/-])/(?:home|Users|workspace|workspaces|root|var/folders)/[^\s`'\")]+"),
    re.compile(r"[A-Za-z]:\\(?:Users|work|workspace|Temp|Program Files)\\[^\s`'\")]+"),
)
MAX_SKILL_LINES = 500
MAX_DESCRIPTION_CHARS = 1024


def read_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must start with YAML frontmatter '---'")
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        raise ValueError("unterminated YAML frontmatter")

    fm_lines = lines[1:end_idx]
    out: dict[str, str] = {}
    i = 0
    while i < len(fm_lines):
        raw = fm_lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        if ":" not in raw:
            raise ValueError(f"invalid frontmatter line: {raw!r}")
        key, rest = raw.split(":", 1)
        key = key.strip()
        if not key:
            raise ValueError("empty frontmatter key")
        if key in out:
            raise ValueError(f"duplicate frontmatter field: {key!r}")
        val = rest.strip()
        if val in (">-", ">", "|-", "|") or val.startswith((">- ", "> ", "|- ", "| ")):
            style = val.split()[0]
            block: list[str] = []
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith((" ", "\t")) or fm_lines[i].strip() == ""):
                block.append(fm_lines[i])
                i += 1
            non_empty = [b for b in block if b.strip()]
            indent = min((len(b) - len(b.lstrip(" ")) for b in non_empty), default=0)
            stripped = [b[indent:] if len(b) >= indent else "" for b in block]
            if style.startswith(">"):
                joined = " ".join(s.strip() for s in stripped if s.strip())
            else:
                joined = "\n".join(stripped)
            out[key] = joined.rstrip("\n") if style.endswith("-") else joined
            continue
        if val in ("null", "true", "false") or val.startswith(("[", "{")) or val.isdigit():
            raise ValueError(f"frontmatter field {key!r} must be a string scalar, got {val!r}")
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
        out[key] = val
        i += 1
    return out


def check_stdlib_only(script_path: Path, local_modules: set[str]) -> list[str]:
    errors: list[str] = []
    try:
        tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    except SyntaxError as exc:
        return [f"{script_path.name}: syntax error: {exc}"]

    stdlib = set(sys.stdlib_module_names) | local_modules | {"__future__"}
    non_stdlib: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib:
                    non_stdlib.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib:
                    non_stdlib.add(top)
    if non_stdlib:
        errors.append(f"{script_path.name}: non-stdlib imports: {', '.join(sorted(non_stdlib))}")
    return errors


def _extract_link_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")]
    else:
        target = target.split()[0]
    return target


def validate_skill_package(skill_dir: Path) -> list[str]:
    errors: list[str] = []
    root = skill_dir.resolve()
    if not root.is_dir():
        return [f"skill directory does not exist: {skill_dir}"]

    skill_md = root / "SKILL.md"
    if not skill_md.is_file():
        return ["missing SKILL.md"]

    text = skill_md.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > MAX_SKILL_LINES:
        errors.append(f"SKILL.md exceeds {MAX_SKILL_LINES} lines ({len(lines)})")

    try:
        fm = read_frontmatter(text)
    except ValueError as exc:
        errors.append(f"frontmatter error: {exc}")
        fm = {}

    name = fm.get("name", "")
    desc = fm.get("description", "")
    is_source_worktree = (
        bool(name)
        and (root / ".git").exists()
        and (root / "pyproject.toml").is_file()
        and root.name.startswith(f"{name}-")
    )
    if not NAME_RE.fullmatch(name):
        errors.append(f"invalid frontmatter name: {name!r}")
    elif name != root.name and not is_source_worktree:
        errors.append(f"frontmatter name {name!r} does not match folder name {root.name!r}")
    if not desc or len(desc) > MAX_DESCRIPTION_CHARS:
        errors.append(f"frontmatter description must be 1..{MAX_DESCRIPTION_CHARS} chars (got {len(desc)})")

    # Check noncanonical spelling drift
    if "safely-aborted" in text:
        errors.append("SKILL.md: noncanonical spelling 'safely-aborted' (use 'safely_aborted')")

    # Check links in SKILL.md (relative only, no duplicates, no escape, no symlink)
    seen_targets: set[str] = set()
    for match in MD_LINK_RE.finditer(text):
        raw_target = _extract_link_target(match.group(1))
        if raw_target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path_only = unquote(raw_target.split("#", 1)[0])
        if not path_only:
            continue
        if path_only.startswith("/"):
            errors.append(f"SKILL.md: absolute link not permitted: {raw_target}")
            continue
        candidate = root / path_only
        if candidate.is_symlink():
            errors.append(f"SKILL.md: symlink link target not permitted: {raw_target}")
            continue
        try:
            resolved = candidate.resolve()
            rel_norm = resolved.relative_to(root).as_posix()
        except ValueError:
            errors.append(f"SKILL.md: link escapes the skill directory: {raw_target}")
            continue
        if not resolved.exists():
            errors.append(f"SKILL.md: linked file does not exist: {raw_target}")
            continue
        if rel_norm in seen_targets:
            errors.append(f"SKILL.md: duplicate conditional reference link: {rel_norm}")
        else:
            seen_targets.add(rel_norm)

    # Check symlinks & absolute local path leaks across canonical package directories
    scan_dirs = [root / d for d in ("references", "schemas", "examples", "docs")]
    scan_files = [skill_md]
    for sd in scan_dirs:
        if not sd.is_dir():
            continue
        for p in sorted(sd.rglob("*")):
            if p.is_symlink():
                errors.append(f"{p.relative_to(root).as_posix()}: symlink not permitted")
                continue
            if p.is_file() and p.suffix.lower() in {".md", ".json", ".toml", ".py", ".txt"}:
                scan_files.append(p)

    for sf in scan_files:
        content = sf.read_text(encoding="utf-8", errors="replace")
        for pat in ABS_PATH_PATTERNS:
            if pat.search(content):
                errors.append(f"{sf.relative_to(root).as_posix()}: contains an absolute local filesystem path")
                break

    # Check schemas parse as strict JSON
    schemas_dir = root / "schemas"
    if schemas_dir.is_dir():
        for sp in sorted(schemas_dir.glob("*.json")):
            try:
                keelpin.load_strict_json(sp.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"schemas/{sp.name}: invalid strict JSON: {exc}")

    # Check examples/ lockfiles and compare reports
    examples_dir = root / "examples"
    if examples_dir.is_dir():
        for lf in sorted(examples_dir.rglob("behavior.lock.json")):
            try:
                lock_data, lock_sha = keelpin.load_lock_file(lf)
            except keelpin.KeelpinError as exc:
                errors.append(f"{lf.relative_to(root).as_posix()}: {exc}")
                continue
            # Also verify fixture digests in example consumer directory
            ex_repo = lf.parent
            for prop in lock_data["properties"]:
                fp = ex_repo / prop["fixture"]["path"]
                if not fp.is_file():
                    errors.append(f"{lf.relative_to(root).as_posix()}: missing example fixture {prop['fixture']['path']}")
                elif keelpin.sha256_file(fp) != prop["fixture"]["sha256"]:
                    errors.append(f"{lf.relative_to(root).as_posix()}: fixture digest mismatch {prop['fixture']['path']}")

        # Check no filename overlap between top-level examples and evals/fixtures/corpus
        ex_names = {p.name for p in examples_dir.glob("*.json")}
        fix_dir = root / "evals" / "fixtures"
        if fix_dir.is_dir():
            fix_names = {p.name for p in fix_dir.glob("*.json")}
            overlap = sorted(ex_names & fix_names)
            if overlap:
                errors.append(f"examples/ and evals/fixtures/ share filenames: {', '.join(overlap)}")

    # Check scripts/*.py are stdlib-only and --help exits 0
    scripts_dir = root / "scripts"
    if scripts_dir.is_dir():
        py_scripts = sorted(scripts_dir.glob("*.py"))
        local_mods = {p.stem for p in py_scripts}
        for sp in py_scripts:
            ast_errs = check_stdlib_only(sp, local_mods)
            if ast_errs:
                errors.extend(ast_errs)
                continue
            proc = subprocess.run(
                [sys.executable, "-B", str(sp), "--help"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0:
                errors.append(f"{sp.name}: --help exited {proc.returncode}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Keelpin skill package structure, frontmatter, links, scripts, and examples."
    )
    parser.add_argument("--skill-dir", type=Path, default=ROOT, help="skill root directory")
    parser.add_argument("--json", action="store_true", help="emit JSON report to stdout")
    parser.add_argument("--out", type=Path, default=None, help="write JSON report to explicit new file")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if not args.skill_dir.is_dir():
        sys.stderr.write(f"error: skill directory not found: {args.skill_dir}\n")
        return 2
    if args.out is not None and args.out.exists():
        sys.stderr.write(f"error: refusing to overwrite existing output file: {args.out}\n")
        return 2

    errors = validate_skill_package(args.skill_dir)
    disposition = "generated" if args.out is not None else "ephemeral"
    report: dict[str, Any] = {
        "schema": "keelpin.skill-validation/1",
        "ok": len(errors) == 0,
        "disposition": disposition,
        "error_count": len(errors),
        "errors": errors,
    }
    text = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    elif args.json:
        sys.stdout.write(text)
    else:
        if report["ok"]:
            sys.stdout.write("OK: Keelpin skill package passed all checks.\n")
        else:
            sys.stdout.write("FAIL:\n" + "\n".join(f"- {e}" for e in errors) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
