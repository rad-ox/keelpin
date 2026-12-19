"""Package conformance, schema checks, and routing-boundary audit for Keelpin."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import keelpin  # noqa: E402
import validate_skill  # noqa: E402


class SkillPackageTests(unittest.TestCase):
    def invoke(self, *args: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "validate_skill.py"), *(str(a) for a in args)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_cli_metadata_matches_normal_parser_without_loading_engine(self):
        source = """
import sys
import keelpin

try:
    sys.exit(keelpin.main(sys.argv[1:]))
finally:
    assert "keelpin_core" not in sys.modules
    assert "keelpin_runtime" not in sys.modules
"""
        for flag, columns in (("--help", "80"), ("-h", "20"), ("--version", "80"), ("--version", "20")):
            with self.subTest(flag=flag, columns=columns):
                env = os.environ | {"COLUMNS": columns, "KEELPIN_EDITION": "enterprise"}
                fast = subprocess.run(
                    [sys.executable, "-B", "-c", source, flag], cwd=SCRIPTS,
                    env=env, capture_output=True, timeout=30, check=True,
                )
                parsed = subprocess.run(
                    [sys.executable, "-B", "scripts/keelpin.py", flag, "export-evidence"], cwd=ROOT,
                    env=env, capture_output=True, timeout=30, check=True,
                )
                self.assertEqual(fast.stdout, parsed.stdout)
                self.assertEqual(fast.stderr, parsed.stderr)

    def test_validate_skill_passes_cleanly(self):
        skill_root = ROOT / "skills" / "keelpin" if (ROOT / "skills" / "keelpin" / "SKILL.md").is_file() else ROOT
        res = self.invoke("--skill-dir", skill_root, "--json")
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        report = json.loads(res.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["error_count"], 0)
        self.assertEqual(report["disposition"], "ephemeral")

    def test_broken_package_findings_caught(self):
        skill_src = ROOT / "skills" / "keelpin" if (ROOT / "skills" / "keelpin" / "SKILL.md").is_file() else ROOT
        with tempfile.TemporaryDirectory(dir=ROOT, prefix=".keelpin-package-test-") as work:
            root = Path(work) / "keelpin"
            root.mkdir()
            for name in ("SKILL.md", "EDITIONS.md"):
                shutil.copyfile(skill_src / name, root / name)
            for name in ("references", "schemas", "examples", "scripts"):
                shutil.copytree(skill_src / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
            skill = root / "SKILL.md"
            text = skill.read_text(encoding="utf-8")
            heading = "## Conditional Reference Loading\n"
            text = text.replace(
                heading,
                heading
                + "\n"
                + "[dup](./references/../references/lock-and-comparison-semantics.md)\n"
                + "[missing](references/does-not-exist.md)\n"
                + "[escape](%2e%2e/outside.md)\n",
            )
            skill.write_text(text + "\n`safely-aborted`\n", encoding="utf-8")
            (root / "references" / "leak.md").write_text("See `/workspace/secret.txt`.\n", encoding="utf-8")
            (root / "scripts" / "build_fixture_wheels.py").write_text(
                "import third_party_lib\nraise RuntimeError('should not execute')\n",
                encoding="utf-8",
            )
            res = self.invoke("--skill-dir", root, "--json")
            self.assertEqual(res.returncode, 1, res.stderr or res.stdout)
            report = json.loads(res.stdout)
            self.assertFalse(report["ok"])
            for expected in (
                "duplicate conditional reference link",
                "linked file does not exist",
                "link escapes the skill directory",
                "noncanonical spelling",
                "contains an absolute local filesystem path",
                "non-stdlib imports",
            ):
                with self.subTest(expected=expected):
                    self.assertTrue(any(expected in err for err in report["errors"]), report["errors"])


class RoutingAndBoundaryAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        skill_path = ROOT / "skills" / "keelpin" / "SKILL.md"
        if not skill_path.is_file():
            skill_path = ROOT / "SKILL.md"
        cls.skill_text = skill_path.read_text(encoding="utf-8")
        cls.fm = validate_skill.read_frontmatter(cls.skill_text)
        cls.desc = cls.fm["description"]

    def test_frontmatter_routing_and_exclusions(self):
        self.assertEqual(self.fm["name"], "keelpin")
        self.assertLessEqual(len(self.desc), 1024)
        # Positive & indirect natural-language trigger
        self.assertIn("behavior.lock.json", self.desc)
        self.assertIn("tests are green", self.desc)
        self.assertIn("silently changed", self.desc)
        self.assertIn("owner_decision: null", self.desc)
        self.assertIn("zero .drift/", self.desc)
        for marker in ("24 BEHAVIOR LOCK", "23 DELETE", "Python/pip", "Node/npm", "export-evidence", "verify-evidence"):
            self.assertIn(marker, self.desc)
        # Clean anti-triggers for sibling tools and out-of-perimeter tasks
        for exclusion in (
            "Countergreen",
            "DRIFT",
            "Assertide",
            "Riskweir",
            "feature specs",
            "SBOM",
            "test pruning",
            "code deletion",
        ):
            with self.subTest(exclusion=exclusion):
                self.assertIn(exclusion, self.desc)

    def test_standalone_and_authority_invariants_in_skill_body(self):
        for marker in (
            "24 · BEHAVIOR LOCK",
            "23 · DELETE",
            "zero `.drift/`",
            "owner_decision: null",
            'action_authority: "none"',
            "two identical failures != preservato",
            "preservato != upgrade/merge/release/delete mandate",
            "tested_cases",
            "delete-check",
            "--schema-version 2",
            "Node/npm needs both tools on `PATH`",
            "unexecuted set != removable",
            "removal diff != only the workaround",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, self.skill_text)
        self.assertNotIn("not yet implemented", self.skill_text)

    def test_schemas_match_canonical_constants(self):
        lock_schema = keelpin.load_strict_json((ROOT / "schemas" / "keelpin-lock.schema.json").read_text(encoding="utf-8"))
        cmp_schema = keelpin.load_strict_json((ROOT / "schemas" / "keelpin-compare.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(lock_schema["properties"]["schema"]["const"], keelpin.LOCK_SCHEMA)
        self.assertEqual(cmp_schema["properties"]["schema"]["const"], keelpin.COMPARE_SCHEMA)
        self.assertEqual(cmp_schema["properties"]["owner_decision"]["type"], "null")
        self.assertEqual(cmp_schema["properties"]["action_authority"]["const"], "none")
        for schema in (lock_schema["properties"], cmp_schema["properties"]["scope"]["properties"]):
            self.assertEqual(set(schema["ecosystem"]["enum"]), {"python", "node", "cargo", "cli"})
            self.assertEqual(set(schema["package_manager"]["enum"]), {"pip", "npm", "cargo", "cli"})
        schema_reasons = set(cmp_schema["properties"]["matrix"]["items"]["properties"]["reason"]["enum"])
        self.assertEqual(schema_reasons, keelpin.VALID_REASONS)

        # Packaging metadata matches zero-dependency stdlib contract
        import tomllib
        manifest = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg = manifest["project"]
        self.assertEqual(pkg["name"], "keelpin")
        self.assertEqual(pkg["version"], keelpin.KEELPIN_VERSION)
        self.assertEqual(pkg["dependencies"], [])
        self.assertEqual(pkg["scripts"]["keelpin"], "keelpin:main")
        self.assertEqual(set(manifest["tool"]["setuptools"]["py-modules"]), {
            "keelpin", "keelpin_authoring", "keelpin_cli_cmds", "keelpin_compare", "keelpin_core",
            "keelpin_delete", "keelpin_discover", "keelpin_editions", "keelpin_evidence",
            "keelpin_exec", "keelpin_jcs", "keelpin_lock", "keelpin_native_locks", "keelpin_pr",
            "keelpin_removal", "keelpin_removal_plan", "keelpin_report", "keelpin_runtime",
            "keelpin_scheduler", "keelpin_staging",
        })

    def test_no_unresolved_action_placeholders_and_readme_suite_selector(self):
        import re

        forbidden = re.compile(
            r"<release-sha>|<commit-sha>|<version-tag>|uses:\s*rad-ox/keelpin@(?:main|master|HEAD)\b",
            re.I,
        )
        files = [
            ROOT / "README.md",
            ROOT / "EDITIONS.md",
            ROOT / "action.yml",
            ROOT / ".github/actions/keelpin-check/action.yml",
            *sorted((ROOT / "templates").rglob("*.yml")),
            *sorted((ROOT / ".github/workflows").glob("*.yml")),
        ]
        for path in files:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(forbidden.search(text), f"Unresolved placeholder or floating ref in {path.relative_to(ROOT)}")

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Problem you need to answer", readme)
        for tool in ("DRIFT", "Countergreen", "Assertide", "Keelpin", "Riskweir", "Tarebeam"):
            with self.subTest(tool=tool):
                self.assertIn(tool, readme)


if __name__ == "__main__":
    unittest.main()
