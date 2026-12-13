"""Native delete-check fixtures and fail-closed verification tests."""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "evals" / "fixtures" / "delete_check"
WHEELHOUSE = FIXTURES.parent / "wheelhouse"
GOLD = json.loads((FIXTURES / "gold_expected.json").read_text(encoding="utf-8"))["cases"]
CASES = sorted(GOLD)
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import keelpin


def tree_digest(repo: Path) -> str:
    files = sorted((p.relative_to(repo).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest())
                   for p in repo.rglob("*") if p.is_file())
    return hashlib.sha256(json.dumps(files).encode()).hexdigest()


class DeleteCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(dir=ROOT, prefix=".delete-check-tests-")
        cls.addClassCleanup(temporary.cleanup)
        cls.scratch = Path(temporary.name)
        cls.cache = cls.scratch / "cache"

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "keelpin.py"), *map(str, args)],
            cwd=ROOT, env={**os.environ, "TMPDIR": str(self.scratch)},
            capture_output=True, text=True, timeout=90,
        )

    def delete(self, repo, *args, **kwargs):
        return self.cli("delete-check", "--repo", repo, "--lock", kwargs.get("lock", "behavior.lock.json"),
                        "--find-links", WHEELHOUSE, "--cache-dir", self.cache, *args)

    def gold_result(self, case, *args):
        repo = FIXTURES / case
        return self.delete(repo, *(arg for v in GOLD[case]["supported_versions"] for arg in ("--supported-version", v)), *args)

    def copy_case(self, case, name):
        return shutil.copytree(FIXTURES / case, self.scratch / name)

    def verify(self, repo, report, *args):
        path = self.scratch / "verify-report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return self.cli("verify", "--report", path, "--lock", repo / "behavior.lock.json", "--json", *args)

    def test_gold_cases_and_checkout_bytes(self):
        for case, expected in GOLD.items():
            with self.subTest(case=case):
                repo = FIXTURES / case
                before = tree_digest(repo)
                result = self.gold_result(case, "--json")
                self.assertEqual(tree_digest(repo), before)
                self.assertEqual(result.returncode, expected["expected_exit_code"], result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["completion_state"], expected["expected_completion_state"])
                self.assertEqual(report["summary"]["overall_status"], expected["expected_overall_status"])
                self.assertEqual(report["summary"]["removable_on_tested_matrix"], expected["expected_removable_on_tested_matrix"])
                self.assertEqual(report["scope"]["quantifier"], "tested_cases")
                self.assertIsNone(report["owner_decision"])
                self.assertEqual(report["action_authority"], "none")
                self.assertEqual(
                    {row["version"]: {k: row[k] for k in ("status", "change_kind", "reason")} for row in report["matrix"]},
                    expected["expected_by_version"],
                )
                draft = report["proposed_lock_draft"]
                self.assertEqual(report["removal_drafts"][0]["eligible_for_owner_review"], expected["expected_removable_on_tested_matrix"])
                self.assertIsNone(report["removal_drafts"][0]["owner_decision"])
                if expected["expected_removable_on_tested_matrix"]:
                    self.assertEqual(keelpin.validate_lock_data(draft), [])
                    original, _ = keelpin.load_lock_file(repo / "behavior.lock.json")
                    self.assertEqual(draft, {**original, "workarounds": []})
                else:
                    self.assertIsNone(draft)
                verified = self.verify(repo, report, "--repo", repo, "--find-links", WHEELHOUSE)
                self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
                self.assertTrue(json.loads(verified.stdout)["ok"])

    def test_deterministic_json_and_markdown_replays_with_cache_reuse(self):
        repo = FIXTURES / CASES[2]
        for fmt in ("json", "md", "both"):
            with self.subTest(format=fmt):
                first, second = (self.delete(repo, "--format", fmt, "--repeats", "2") for _ in range(2))
                self.assertEqual(first.returncode, 0, first.stderr)
                self.assertEqual(second.returncode, 0, second.stderr)
                self.assertEqual(first.stdout, second.stdout)
                self.assertNotIn(str(self.scratch), first.stdout)
                self.assertNotIn("keelpin_delete_", first.stdout)
                if fmt != "json":
                    self.assertIn("conditional certificate", first.stdout)
                    self.assertIn("owner_decision: null", first.stdout)
                    self.assertIn("does not authorize code deletion", first.stdout)

    def test_patch_failures_and_escaping_patch_path(self):
        for reason in ("workaround_patch_missing", "workaround_patch_digest_mismatch", "workaround_patch_failed",
                       "workaround_not_isolable", "workaround_patch_path_invalid"):
            with self.subTest(reason=reason):
                repo = self.copy_case(CASES[2], reason)
                lock_path = repo / "behavior.lock.json"
                lock = json.loads(lock_path.read_text(encoding="utf-8"))
                selectors = lock["workarounds"][0]["selectors"]
                patch = repo / selectors["without_patch_path"]
                if reason == "workaround_patch_missing":
                    patch.unlink()
                elif reason == "workaround_patch_digest_mismatch":
                    patch.write_bytes(patch.read_bytes() + b"\n")
                elif reason == "workaround_patch_path_invalid":
                    source = FIXTURES / CASES[2] / selectors["without_patch_path"]
                    patch.unlink()
                    patch.symlink_to(source)
                else:
                    if reason == "workaround_patch_failed":
                        patch.write_text(patch.read_text(encoding="utf-8").replace("Legacy workaround", "Unmatched context"),
                                         encoding="utf-8")
                    else:
                        path = lock["properties"][0]["fixture"]["path"]
                        original = (repo / path).read_text(encoding="utf-8").splitlines(keepends=True)
                        patch.write_text("".join(difflib.unified_diff(
                            original, ["# Changed fixture\n", *original], f"a/{path}", f"b/{path}",
                        )), encoding="utf-8")
                    selectors["without_patch_sha256"] = keelpin.sha256_file(patch)
                    lock_path.write_text(json.dumps(lock), encoding="utf-8")
                before = tree_digest(repo)
                result = self.delete(repo, "--json")
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual({(row["status"], row["reason"]) for row in report["matrix"]}, {("non verificato", reason)})
                self.assertEqual(tree_digest(repo), before)

    def test_applied_patch_can_regress_and_draft_removes_only_a_preserved_workaround(self):
        repo = self.copy_case(CASES[2], "mixed")
        lock_path = repo / "behavior.lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        needed = copy.deepcopy(lock["workarounds"][0])
        needed["id"] = "wa-still-needed"
        original = (repo / "consumer_app.py").read_text(encoding="utf-8").splitlines(keepends=True)
        changed = [line.replace("encode_payload(normalized)", 'b"{}"') for line in original]
        patch = repo / "patches" / "regression.diff"
        patch.write_text("".join(difflib.unified_diff(
            original, changed, "a/consumer_app.py", "b/consumer_app.py",
        )), encoding="utf-8")
        needed["selectors"].update(without_patch_path="patches/regression.diff",
                                   without_patch_sha256=keelpin.sha256_file(patch))
        lock["workarounds"].append(needed)
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        before = tree_digest(repo)
        result = self.delete(repo, "--json")
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"]["counts"], {"preservato": 2, "modificato": 2, "non verificato": 0})
        self.assertFalse(report["summary"]["removable_on_tested_matrix"])
        self.assertEqual(report["proposed_lock_draft"], {**lock, "workarounds": [needed]})
        out = self.scratch / "filtered-report.json"
        filtered = self.delete(repo, "--workaround", lock["workarounds"][0]["id"], "--json", "--out", out)
        self.assertEqual(filtered.returncode, 0, filtered.stderr)
        self.assertEqual(filtered.stdout, "")
        filtered_report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(filtered_report["disposition"], "generated")
        self.assertEqual(filtered_report["proposed_lock_draft"]["workarounds"], [needed])
        self.assertEqual(tree_digest(repo), before)

    def test_verifier_rejects_tampered_authority_removability_artifacts_and_shape(self):
        for case in CASES[1::2]:
            repo = FIXTURES / case
            original = self.gold_result(case, "--json")
            self.assertIn(original.returncode, (1, 2), original.stderr)
            report = json.loads(original.stdout)
            for mutation in ("authority", "draft_authority", "removability", "workaround_removability",
                             "artifact", "extra", "unknown_schema", "coverage"):
                with self.subTest(case=case, mutation=mutation):
                    changed = copy.deepcopy(report)
                    if mutation == "authority":
                        changed["owner_decision"] = "approved"
                    elif mutation == "draft_authority":
                        changed["removal_drafts"][0]["owner_decision"] = "approved"
                    elif mutation == "removability":
                        changed["summary"]["removable_on_tested_matrix"] = True
                    elif mutation == "workaround_removability":
                        changed["workarounds_summary"][0]["removable_on_tested_matrix"] = True
                    elif mutation == "artifact":
                        artifact = next(a for a in changed["artifacts"] if a["verified"])
                        artifact.update(verified=False, actual_sha256=None)
                        for row in changed["matrix"]:
                            if (row["version"], row["environment"]) == (artifact["version"], artifact["environment"]):
                                for side in ("with_workaround", "without_workaround"):
                                    row[side]["artifact_sha256"] = None
                    elif mutation == "extra":
                        changed["matrix"][0]["without_workaround"]["extra"] = 1
                    elif mutation == "unknown_schema":
                        changed["schema"] = "keelpin.unknown/1"
                    else:
                        changed["matrix"].pop()
                    result = self.verify(repo, changed)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertFalse(json.loads(result.stdout)["ok"])

    def test_joint_removal_withholds_cumulative_draft_and_partial_scope_discloses_exclusions(self):
        # D1/D2/D3/D5 + A,B green / C red on real ledgermath wheels (1.8.3 and 1.9.0).
        repo = self.copy_case(CASES[0], "dual-workarounds")
        (repo / "consumer_app.py").write_text(
            "from decimal import Decimal, ROUND_HALF_UP\n"
            "import os\n"
            "from ledgermath import quantize_amount\n\n"
            "def format_invoice(amount: str) -> str:\n"
            "    guard_a = os.environ.get('KEELPIN_WA_A', '1') == '1'\n"
            "    guard_b = os.environ.get('KEELPIN_WA_B', '1') == '1'\n"
            "    guard_c = os.environ.get('KEELPIN_WA_C', '1') == '1'\n"
            "    if not guard_c:\n"
            "        return '0.00'\n"
            "    if guard_a or guard_b:\n"
            "        val = Decimal(amount).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP)\n"
            "        return f'{val:.2f}'\n"
            "    return f'{quantize_amount(amount, places=2):.2f}'\n",
            encoding="utf-8",
        )
        lock_path = repo / "behavior.lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        # Pin 1.8.3 (banker's rounding -> 2.22 on 2.225) and 1.9.0 (half-up -> 2.23).
        w183 = WHEELHOUSE / "ledgermath-1.8.3-py3-none-any.whl"
        lock["pinned_versions"][0] = {
            "version": "1.8.3",
            "artifacts": [{"environment": "py3-any", "filename": w183.name, "sha256": keelpin.sha256_file(w183)}],
        }
        wa_a = {
            "id": "wa-a", "code_ref": "consumer_app.py:format_invoice",
            "protected_properties": ["invoice-half-cent-rounds-half-up"],
            "selectors": {"kind": "env_vars", "with_workaround": {"KEELPIN_WA_A": "1"},
                          "without_workaround": {"KEELPIN_WA_A": "0"}},
        }
        wa_b = {
            "id": "wa-b", "code_ref": "consumer_app.py:format_invoice",
            "protected_properties": ["invoice-half-cent-rounds-half-up"],
            "selectors": {"kind": "env_vars", "with_workaround": {"KEELPIN_WA_B": "1"},
                          "without_workaround": {"KEELPIN_WA_B": "0"}},
        }
        wa_c = {
            "id": "wa-c", "code_ref": "consumer_app.py:format_invoice",
            "protected_properties": ["invoice-half-cent-rounds-half-up"],
            "selectors": {"kind": "env_vars", "with_workaround": {"KEELPIN_WA_C": "1"},
                          "without_workaround": {"KEELPIN_WA_C": "0"}},
        }

        # D1: A and B both pass individually -> proposed_lock_draft MUST be None, verifier rejects cumulative draft.
        lock["workarounds"] = [wa_a, wa_b]
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        d1 = self.delete(repo, "--json")
        self.assertEqual(d1.returncode, 0, d1.stderr)
        d1_report = json.loads(d1.stdout)
        self.assertIsNone(d1_report["proposed_lock_draft"])
        self.assertTrue(any("joint removal of wa-a, wa-b was not executed" in lim for lim in d1_report["limitations"]))
        self.assertTrue(any("inert selector" in lim for lim in d1_report["limitations"]))
        self.assertEqual(self.verify(repo, d1_report).returncode, 0)
        tampered = copy.deepcopy(d1_report)
        tampered["proposed_lock_draft"] = {**lock, "workarounds": []}
        self.assertEqual(self.verify(repo, tampered).returncode, 2)

        # A+B green, C red -> overall removable is False AND proposed_lock_draft MUST STILL be None.
        lock["workarounds"] = [wa_a, wa_b, wa_c]
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        abc = self.delete(repo, "--json")
        self.assertEqual(abc.returncode, 2, abc.stderr)
        abc_report = json.loads(abc.stdout)
        self.assertFalse(abc_report["summary"]["removable_on_tested_matrix"])
        self.assertIsNone(abc_report["proposed_lock_draft"])
        self.assertTrue(any("joint removal of wa-a, wa-b was not executed" in lim for lim in abc_report["limitations"]))

        # D2: Explicit combined workaround disabling A and B together fails on 1.8.3 and surfaces input witness.
        wa_ab = {
            "id": "wa-ab-joint", "code_ref": "consumer_app.py:format_invoice",
            "protected_properties": ["invoice-half-cent-rounds-half-up"],
            "selectors": {"kind": "env_vars",
                          "with_workaround": {"KEELPIN_WA_A": "1", "KEELPIN_WA_B": "1"},
                          "without_workaround": {"KEELPIN_WA_A": "0", "KEELPIN_WA_B": "0"}},
        }
        lock["workarounds"] = [wa_ab]
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        d2 = self.delete(repo, "--json")
        self.assertEqual(d2.returncode, 2, d2.stderr)
        d2_report = json.loads(d2.stdout)
        self.assertEqual(d2_report["workarounds_summary"][0]["failing_versions"], ["1.8.3"])
        self.assertEqual(d2_report["workarounds_summary"][0]["verified_versions"], ["1.9.0"])
        self.assertIsNone(d2_report["proposed_lock_draft"])
        d2_brief = self.delete(repo, "--format", "brief")
        self.assertEqual(d2_brief.returncode, 2, d2_brief.stderr)
        self.assertIn('"amount":"2.225"', d2_brief.stdout)
        self.assertLessEqual(len(d2_brief.stdout.encode("utf-8")), 1536)
        d2_md = self.delete(repo, "--format", "md")
        self.assertEqual(d2_md.returncode, 2, d2_md.stderr)
        self.assertIn('input=`{"amount":"2.225"}`', d2_md.stdout)

        # D3: Partial scope (--supported-version 1.9.0 excludes 1.8.3) withholds lock draft and discloses exclusion.
        d3 = self.delete(repo, "--supported-version", "1.9.0", "--json")
        self.assertEqual(d3.returncode, 0, d3.stderr)
        d3_report = json.loads(d3.stdout)
        self.assertIsNone(d3_report["proposed_lock_draft"])
        self.assertTrue(any("excluded from this run: 1.8.3" in lim for lim in d3_report["limitations"]))
        self.assertEqual(self.verify(repo, d3_report).returncode, 0)
        missing_lim = copy.deepcopy(d3_report)
        missing_lim["limitations"] = missing_lim["limitations"][:3]
        self.assertEqual(self.verify(repo, missing_lim).returncode, 2)

    def test_configuration_cannot_write_to_consumer_or_lock(self):
        repo = self.copy_case(CASES[0], "config")
        external = self.scratch / "external-lock.json"
        shutil.copyfile(repo / "behavior.lock.json", external)
        before = tree_digest(repo)
        for options in (("--workaround", "unknown"), ("--environment", "unknown"),
                        ("--out", repo / "report.json"), ("--cache-dir", repo / "cache")):
            with self.subTest(options=options):
                self.assertEqual(self.delete(repo, *options).returncode, 3)
        result = self.delete(repo, "--force", "--out", external, lock=external)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(external.read_bytes(), (repo / "behavior.lock.json").read_bytes())
        self.assertEqual(tree_digest(repo), before)
        lock = json.loads(external.read_text(encoding="utf-8"))
        lock["workarounds"] = []
        external.write_text(json.dumps(lock), encoding="utf-8")
        result = self.delete(repo, lock=external)
        self.assertEqual(result.returncode, 3, result.stderr)


if __name__ == "__main__":
    unittest.main()
