PYTHON ?= python3
PREFIX_BIN ?= $(HOME)/.local/bin
COPILOT_SKILLS ?= $(HOME)/.copilot/skills
AGENTS_SKILLS ?= $(HOME)/.agents/skills

.DEFAULT_GOAL := ci
.PHONY: test test-fast wheels-check tarballs-check skill-check svg-check demo check-no-keys export-check install-check install uninstall install-local ci
.NOTPARALLEL:

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m unittest discover -s evals -p 'test_*.py' -v

test-fast:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m unittest -v $(wildcard \
		evals/test_routing_and_package.py evals/test_evidence_interop.py \
		evals/test_native_locks.py evals/test_runtime_sandbox.py \
		evals/test_discover_and_ux.py evals/test_tier_s_features.py \
		evals/test_editions_tier_gating.py evals/test_delete_check.py evals/test_node_adapter.py)

wheels-check:
	$(PYTHON) -B scripts/build_fixture_wheels.py --root . --check

tarballs-check:
	$(PYTHON) -B scripts/build_node_tarballs.py --root . --check

skill-check:
	@skill_dir="."; if [ -f "skills/keelpin/SKILL.md" ]; then skill_dir="skills/keelpin"; fi; \
	$(PYTHON) -B scripts/validate_skill.py --skill-dir "$$skill_dir" --json

define SVG_CHECK
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ns = "{http://www.w3.org/2000/svg}"
remote = re.compile(r"(?:[a-z][a-z0-9+.-]*://|(?<!:)//|@import)", re.I)
for name in ("icon", "logo", "banner", "workflow"):
    path = Path("assets") / (name + ".svg")
    raw = path.read_bytes()
    markup = raw.replace(b"\0", b"")
    if re.search(rb"<!DOCTYPE|<!ENTITY|<\?xml-stylesheet", markup, re.I):
        raise SystemExit(f"{path}: unexpected XML declaration")
    root = ET.fromstring(raw)
    title = root.find(ns + "title")
    if root.tag != ns + "svg" or not root.get("viewBox", "").strip() or title is None or not "".join(title.itertext()).strip():
        raise SystemExit(f"{path}: SVG must have a nonempty title and viewBox")
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1].casefold() == "script":
            raise SystemExit(f"{path}: script element")
        for key, value in node.attrib.items():
            if key.rsplit("}", 1)[-1] in {"href", "src", "base"} and not value.strip().startswith("#"):
                raise SystemExit(f"{path}: nonlocal resource reference")
        for value in (*node.attrib.values(), node.text or "", node.tail or ""):
            if remote.search(value) or any(
                not target.strip(" \t\r\n\"'").startswith("#")
                for target in re.findall(r"url\s*\(([^)]*)\)", value, re.I)
            ):
                raise SystemExit(f"{path}: external URL")
endef
export SVG_CHECK

svg-check:
	$(PYTHON) -B -c "$$SVG_CHECK"

demo:
	$(PYTHON) -B scripts/keelpin_demo.py

define KEY_CHECK
import os
from pathlib import Path
import re
import stat

marker = re.compile(rb"BEGIN[ \t]+[^\r\n]*PRIVATE KEY")

def fail(error):
    raise error

found = False
for directory, dirs, names in os.walk(".", onerror=fail):
    dirs[:] = [name for name in dirs if name != ".git"]
    for name in names:
        path = Path(directory) / name
        if stat.S_ISREG(path.lstat().st_mode):
            with path.open("rb") as stream:
                if any(marker.search(line) for line in stream):
                    print(f"Private key marker: {path}")
                    found = True
raise SystemExit(int(found))
endef
export KEY_CHECK

check-no-keys:
	$(PYTHON) -B -c "$$KEY_CHECK"

export-check:
	@if [ -f scripts/export_public.py ]; then \
		$(PYTHON) -B scripts/export_public.py --check; \
	else \
		echo "No exporter in public tree; skipping export-check."; \
	fi

install-local:
	PIP_NO_INDEX=1 $(PYTHON) -m pip install --no-deps -e . --no-build-isolation

install-check:
	sh -n install.sh && sh install.sh --dry-run

install:
	@for link in "$(PREFIX_BIN)/keelpin" "$(COPILOT_SKILLS)/keelpin" "$(AGENTS_SKILLS)/keelpin"; do \
		if [ -e "$$link" ] && [ ! -L "$$link" ]; then \
			printf 'Refusing to replace %s (not a symlink)\n' "$$link" >&2; exit 1; \
		fi; \
	done
	mkdir -p "$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"
	ln -sfn "$(CURDIR)/scripts/keelpin" "$(PREFIX_BIN)/keelpin"
	@skill_src="$(CURDIR)"; \
	if [ -f "$(CURDIR)/skills/keelpin/SKILL.md" ]; then skill_src="$(CURDIR)/skills/keelpin"; fi; \
	ln -sfn "$$skill_src" "$(COPILOT_SKILLS)/keelpin"; \
	ln -sfn "$$skill_src" "$(AGENTS_SKILLS)/keelpin"
	@printf 'Installed Keelpin CLI and skill links from %s\n' "$(CURDIR)"

uninstall:
	@for link in "$(PREFIX_BIN)/keelpin" "$(COPILOT_SKILLS)/keelpin" "$(AGENTS_SKILLS)/keelpin"; do \
		if [ -L "$$link" ]; then rm -f -- "$$link" || exit $$?; fi; \
	done

ci: wheels-check tarballs-check skill-check svg-check demo check-no-keys install-check export-check test
