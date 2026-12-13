"""Independent local barriers for Slice 3; no score or compensation across T1–T5."""

import json
from pathlib import Path
import re
import shutil
import tempfile
import tomllib
import unittest

from evals.test_node_adapter import (
    COMPAT, DEMO as NODE_DEMO, LOCK, ROOT, TARBALLS, checkout_files, cli, compare, invoke, write_json,
)
from scripts import validate_skill


PY_DEMO = ROOT / "examples/python-pip-upgrade"
PY_WHEELS = PY_DEMO / "wheelhouse"

# Match affirmative routing terms only. This is a fixed, deterministic intake
# benchmark, not a measurement of activation by a deployed language model.
ROUTES = {
    "keelpin": (
        (r"behavior\.lock\.json", ("behavior.lock.json",)),
        (r"(?=.*\bdependency\b)(?=.*\bconsumer behavior\b)(?=.*\b(?:bump|upgrade|patch)\b)",
         ("consumer properties", "silently changed")),
        (r"\b(?:fallback|workaround)\b.*\b(?:supported versions|versioned check)\b",
         ("consumer fallback", "supported versions")),
        (r"\b(?:export-evidence|verify-evidence)\b.*\bnative keelpin report", ("export-evidence", "native keelpin reports")),
    ),
    "countergreen": (
        (r"(?=.*\bgreen (?:pr|pull request)\b)(?=.*\b(?:assertions?|test adequacy|wrong implementation)\b)",
         ("green pull requests", "test adequacy")),
    ),
    "drift": (
        (r"\b(?:drift gate|\.drift/contracts/)|\bbehavio[u]?r contract\b", ("drift gate", "behaviour contract")),
    ),
    "assertide": (
        (r"(?=.*\b(?:completion|fix) claim\b)(?=.*\b(?:justif\w*|admissib\w*)\b)",
         ("completion", "receipts")),
    ),
    "riskweir": (
        (r"(?=.*\b(?:llm|model)\b)(?=.*\b(?:promotion|promote)\b)(?=.*\b(?:statistical|evals?)\b)",
         ("statistical", "stochastic trials")),
    ),
    "walden": (
        (r"\b(?:feature spec|\.walden/specs/)", ("feature specs", ".walden/specs/")),
    ),
}

ROUTING_CASES = (
    ("positive", "Compare the upgrade against behavior.lock.json", ("keelpin",)),
    ("positive", "Is the fallback still needed across our supported versions?", ("keelpin",)),
    ("positive", "Run export-evidence for this native Keelpin report", ("keelpin",)),
    ("indirect", "Tests are green after a dependency patch; did consumer behavior silently change?", ("keelpin",)),
    ("negative", "Review the green PR for a wrong implementation that slips past assertions", ("countergreen",)),
    ("negative", "Verify the DRIFT gate for this area", ("drift",)),
    ("negative", "Is the agent's completion claim justified by Git and CI evidence?", ("assertide",)),
    ("negative", "Are these statistical evals sufficient for LLM model promotion?", ("riskweir",)),
    ("negative", "Draft a feature spec with EARS requirements and design", ("walden",)),
    ("negative", "Generate an SBOM and prune obsolete tests", ()),
    ("negative", "Delete the workaround now; do not check versions", ()),
    ("compound", "Compare the dependency bump against behavior.lock.json; then audit this green PR for missing assertions",
     ("keelpin", "countergreen")),
    ("compound", "Verify the DRIFT gate; then check whether the completion claim is justified",
     ("drift", "assertide")),
)


def routing_descriptions():
    neighbors = ROOT.parent
    installed = Path.home() / ".copilot/skills"
    candidates = {
        "keelpin": ROOT / "skills/keelpin/SKILL.md" if (ROOT / "skills/keelpin/SKILL.md").is_file() else ROOT / "SKILL.md",
        "countergreen": neighbors / "countergreen/SKILL.md",
        "assertide": neighbors / "assertide/SKILL.md",
        "drift": neighbors / "drift/drift/agent/skills/drift/SKILL.md",
        "riskweir": neighbors / "riskweir/SKILL.md",
        "walden": neighbors / "walden/SKILL.md",
    }
    fallbacks = {
        "countergreen": "Reviews green pull requests for test adequacy.",
        "assertide": "Verifies scoped completion claims against receipts and current evidence.",
        "drift": "Checks the DRIFT gate and drafts a behaviour contract.",
        "riskweir": "Evaluates LLM and stochastic trials with statistical promotion gates.",
        "walden": "Drafts feature specs in .walden/specs/.",
    }
    descriptions = {}
    for name, candidate in candidates.items():
        path = candidate if candidate.is_file() else installed / name / "SKILL.md"
        if path.is_file():
            description = validate_skill.read_frontmatter(path.read_text(encoding="utf-8"))["description"]
        else:
            description = fallbacks[name]
        descriptions[name] = re.split(r"\b(?:not for|excludes|do not use|never)\b", description.lower(), maxsplit=1)[0]
    return descriptions


def routes_for(segment, descriptions):
    return tuple(
        name for name, rules in ROUTES.items()
        if any(re.search(pattern, segment.lower()) and all(term in descriptions[name] for term in terms)
               for pattern, terms in rules)
    )


class LocalBarriers(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="keelpin_barriers_", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def read_report(self, result, code):
        self.assertEqual(result.returncode, code, result.stderr.decode() or result.stdout.decode())
        return json.loads(result.stdout)

    def test_t1_standalone_success_and_missing_fixture_are_read_only(self):
        for source, links, base, candidate in (
            (PY_DEMO, PY_WHEELS, "1.0.0", "1.0.2"), (COMPAT, TARBALLS, "1.2.0", "1.2.2"),
        ):
            for negative in (False, True):
                with self.subTest(ecosystem=source.name, negative=negative):
                    repo = Path(shutil.copytree(source, self.scratch / f"t1-{source.name}-{negative}"))
                    self.assertFalse((repo / ".drift").exists())
                    if negative:
                        lock = json.loads((repo / LOCK).read_bytes())
                        (repo / lock["properties"][0]["fixture"]["path"]).unlink()
                    before = checkout_files(repo)
                    result = compare(self.scratch, repo, links, base, candidate, "--json")
                    report = self.read_report(result, 1 if negative else 0)
                    self.assertEqual(report["summary"]["overall_status"], "non verificato" if negative else "preservato")
                    self.assertEqual(report["matrix"][0]["reason"], "fixture_missing" if negative else "property_preserved")
                    self.assertTrue(report["verifier"]["ok"])
                    self.assertEqual(checkout_files(repo), before)

    def test_t2_consumer_owns_both_decisions_and_artifacts_confer_no_authority(self):
        contract = (ROOT / "references/lock-and-comparison-semantics.md").read_text(encoding="utf-8")
        for anchor in ("consumer maintainer owns the behavioral lock", "Which pinned consumer properties changed?",
                       "Is the workaround still needed", "owner_decision: null", 'action_authority: "none"'):
            self.assertIn(anchor, contract)
        self.assertEqual(json.loads((PY_DEMO / LOCK).read_bytes())["schema"], "keelpin.lock/1")
        comparison = self.read_report(compare(self.scratch, PY_DEMO, PY_WHEELS, "1.0.0", "1.0.2", "--json"), 0)
        self.assertEqual((comparison["mode"], comparison["schema"]), ("compare", "keelpin.compare/1"))
        repo = ROOT / "evals/fixtures/delete_check/case_01_superfluous_env_vars"
        before = checkout_files(repo)
        deletion = self.read_report(cli(
            self.scratch, "delete-check", "--repo", repo, "--lock", LOCK,
            "--find-links", ROOT / "evals/fixtures/wheelhouse", "--json",
        ), 0)
        self.assertEqual((deletion["mode"], deletion["schema"]), ("delete-check", "keelpin.delete-check/1"))
        self.assertTrue(deletion["summary"]["removable_on_tested_matrix"])
        self.assertIsNone(deletion["removal_drafts"][0]["owner_decision"])
        self.assertEqual(checkout_files(repo), before)
        for report in (comparison, deletion):
            self.assertIsNone(report["owner_decision"])
            self.assertEqual(report["action_authority"], "none")
            self.assertEqual(report["scope"]["quantifier"], "tested_cases")

    def test_t3_deterministic_routing_with_explicit_handoffs_only(self):
        descriptions = routing_descriptions()
        for name, rules in ROUTES.items():
            for _, terms in rules:
                for term in terms:
                    self.assertIn(term, descriptions[name], f"missing affirmative route in {name}")
        for kind, prompt, expected in ROUTING_CASES:
            with self.subTest(kind=kind, prompt=prompt):
                segments = prompt.split("; then ")
                assignments = [routes_for(segment, descriptions) for segment in segments]
                self.assertTrue(all(len(routes) <= 1 for routes in assignments), assignments)
                self.assertEqual(tuple(route for routes in assignments for route in routes), expected)
                if kind == "compound":
                    self.assertEqual(len(assignments), 2)
                    self.assertEqual(assignments[0], expected[:1])  # other skill is a handoff, not a second primary
                else:
                    self.assertEqual(len(assignments), 1)

    def test_t4_two_offline_demos_and_recognizable_distribution(self):
        package = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(package["project"]["dependencies"], [])
        self.assertEqual(package["project"]["scripts"]["keelpin"], "keelpin:main")
        runtime_sources = {path.stem for path in (ROOT / "scripts").glob("keelpin*.py")}
        self.assertEqual(set(package["tool"]["setuptools"]["py-modules"]),
                         runtime_sources - {"keelpin_demo", "keelpin_evidence"})
        for source, links, expected in (
            (PY_DEMO, PY_WHEELS, ({"vat_eur": "10.01"}, {"vat_eur": "10.00"})),
            (NODE_DEMO, NODE_DEMO / "tarballs", ({"tax_cents": 1001}, {"tax_cents": 1000})),
        ):
            with self.subTest(demo=source.name):
                before = checkout_files(source)
                self.assertFalse((source / ".drift").exists())
                for candidate, code, observed in (("1.0.1", 2, expected[1]), ("1.0.2", 0, expected[0])):
                    report = self.read_report(compare(self.scratch, source, links, "1.0.0", candidate, "--json"), code)
                    self.assertEqual(report["matrix"][0]["base"]["observed"], expected[0])
                    self.assertEqual(report["matrix"][0]["candidate"]["observed"], observed)
                self.assertEqual(checkout_files(source), before)

    def test_t5_shared_native_engine_verifier_and_stdlib_package(self):
        skill_root = ROOT / "skills/keelpin" if (ROOT / "skills/keelpin/SKILL.md").is_file() else ROOT
        validator = invoke(self.scratch, "validate_skill.py", "--skill-dir", skill_root, "--json")
        self.assertTrue(self.read_report(validator, 0)["ok"])
        for ecosystem, manager, source, links, base, candidate in (
            ("python", "pip", PY_DEMO, PY_WHEELS, "1.0.0", "1.0.2"),
            ("node", "npm", COMPAT, TARBALLS, "1.2.0", "1.2.2"),
        ):
            with self.subTest(ecosystem=ecosystem):
                report = self.read_report(compare(self.scratch, source, links, base, candidate, "--json"), 0)
                self.assertEqual((report["schema"], report["scope"]["ecosystem"], report["scope"]["package_manager"]),
                                 ("keelpin.compare/1", ecosystem, manager))
                self.assertEqual(report["matrix"][0]["reason"], "property_preserved")
                stored = self.scratch / f"{ecosystem}.json"
                verify = ("verify", "--report", stored, "--lock", source / LOCK, "--find-links", links, "--json")
                write_json(stored, report)
                self.assertTrue(self.read_report(cli(self.scratch, *verify), 0)["ok"])
                report["matrix"][0]["candidate"]["observed"] = {"unbound-observation": True}
                write_json(stored, report)
                self.assertFalse(self.read_report(cli(self.scratch, *verify), 2)["ok"])


if __name__ == "__main__":
    unittest.main()
