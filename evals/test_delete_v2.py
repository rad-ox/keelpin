"""Reproduce the product study against the same pinned offline artifacts."""

import json
from copy import deepcopy
from difflib import unified_diff
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

_EVALS_DIR = Path(__file__).resolve().parent
_SCRIPTS_DIR = _EVALS_DIR.parent / "scripts"
for _p in (str(_EVALS_DIR), str(_SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_delete_check import CASES, FIXTURES, ROOT, SCRIPTS, WHEELHOUSE, keelpin, tree_digest
import keelpin_removal as removal
import keelpin_removal_plan as algebra
from keelpin_jcs import digest, jcs_bytes


CORPUS = FIXTURES.parent / "delete_v2"
CLICK = FIXTURES.parent / "real_pypi"
GOLD = json.loads((CORPUS / "gold.json").read_text(encoding="utf-8"))


def workaround(*members):
    return {
        "id": "wa-" + "".join(members),
        "code_ref": "consumer_app.py",
        "protected_properties": ["consumer-oracle"],
        "selectors": {
            "kind": "env_vars",
            "with_workaround": {"WA_" + member.upper(): "1" for member in members},
            "without_workaround": {"WA_" + member.upper(): "0" for member in members},
        },
    }


class StudyCorpus(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="keelpin-study-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)

    def prepare(self, name, *, click=False, variant="redundant", amount="2.225", joint=False):
        source = CLICK / "cases/click-command-name" if click else FIXTURES / CASES[1]
        wheelhouse = CLICK / "wheelhouse" if click else WHEELHOUSE
        repo = self.tmp / name
        shutil.copytree(CORPUS / ("click" if click else "rounding"), repo)
        shutil.copyfile(source / "pyproject.toml", repo / "pyproject.toml")
        lock_path = repo / "behavior.lock.json"
        lock = json.loads((source / lock_path.name).read_text(encoding="utf-8"))
        prop = lock["properties"][0]
        prop.update(
            id="consumer-oracle",
            comparison={"mode": "exact_match", "expected": "export-command" if click else (
                "2.22" if amount == "2.224" else "2.23"
            )},
            fixture={"path": "observe.py", "sha256": keelpin.sha256_file(repo / "observe.py"), "entrypoint": "observe"},
            inputs={} if click else {"amount": amount, "variant": variant},
        )
        lock["workarounds"] = [workaround("a", "b")] if joint else [workaround("a"), workaround("b")]
        self.write_lock(repo, lock)
        return repo, lock, wheelhouse

    @staticmethod
    def write_lock(repo, lock):
        (repo / "behavior.lock.json").write_text(json.dumps(lock), encoding="utf-8")

    def run_cli(self, command, repo, wheelhouse, *options):
        before = tree_digest(repo)
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "keelpin.py"), command, "--repo", str(repo),
             "--lock", "behavior.lock.json", "--find-links", str(wheelhouse),
             "--cache-dir", str(self.tmp / "cache"), "--json", *options],
            cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, timeout=90,
        )
        self.assertEqual(tree_digest(repo), before)
        self.assertTrue(result.stdout, result.stderr.decode())
        return result.returncode, json.loads(result.stdout)

    def test_v1_golden_c1_through_c4_and_d1_through_d6(self):
        for case, gold in GOLD.items():
            with self.subTest(case=case):
                repo, lock, wheelhouse = self.prepare(
                    case, click=case.startswith("C"), joint=case in {"C2", "D2", "D3", "D4", "D5"},
                    variant={"D5": "inert", "D6": "only-a"}.get(case, "redundant"),
                    amount="2.224" if case == "D4" else "2.225",
                )
                if case in {"C3", "C4"}:
                    state = "0" if case == "C3" else "1"
                    lock["environments"][0]["env_vars"] = {"WA_A": state, "WA_B": state}
                    self.write_lock(repo, lock)
                    status, report = self.run_cli("compare", repo, wheelhouse, "--base-version", "8.1.8",
                                                  "--candidate-version", "8.2.0")
                    self.assertEqual(report["matrix"][0]["candidate"]["observed"], gold["candidate"])
                else:
                    options = ("--supported-version", "1.9.0") if case == "D3" else ()
                    status, report = self.run_cli("delete-check", repo, wheelhouse, *options)
                    observed = {}
                    for row in report["matrix"]:
                        observed.setdefault(row["workaround_id"], []).append(row["without_workaround"]["observed"])
                    self.assertEqual(observed, gold["cells"])
                    if case in {"C1", "C2", "D1", "D2", "D3"}:
                        self.assertIsNone(report["proposed_lock_draft"])
                    if case == "D6":
                        self.assertEqual(report["proposed_lock_draft"]["workarounds"], [workaround("a")])
                self.assertEqual(status, gold["exit"])
                self.assertEqual(report["scope"]["quantifier"], "tested_cases")
                self.assertIsNone(report["owner_decision"])
                self.assertEqual(report["action_authority"], "none")

    def test_v1_repeat_replays_are_deterministic(self):
        repo, _, wheelhouse = self.prepare("repeat")
        first = self.run_cli("delete-check", repo, wheelhouse, "--repeats", "2")
        self.assertEqual(first, self.run_cli("delete-check", repo, wheelhouse, "--repeats", "2"))
        self.assertEqual(first[0], 0)

    def test_jcs_golden_from_node(self):
        vector = json.loads((CORPUS / "jcs-golden.json").read_bytes())
        self.assertEqual(jcs_bytes(vector["value"]), vector["canonical"].encode())
        self.assertEqual(digest(vector["value"]), vector["digest"])

    def run_v2(self, repo, wheelhouse, *options):
        return self.run_cli("delete-check", repo, wheelhouse, "--schema-version", "2", *options)

    def test_v2_joint_evidence_and_alternative_drafts(self):
        for variant, preserved, failing in (
            ("redundant", [["wa-a"], ["wa-b"]], [["wa-a", "wa-b"]]),
            ("compensating", [["wa-a", "wa-b"]], [["wa-a"], ["wa-b"]]),
        ):
            with self.subTest(variant=variant):
                repo, lock, wheels = self.prepare(variant, variant=variant)
                status, report = self.run_v2(repo, wheels)
                self.assertEqual(status, 2)
                self.assertEqual(report["coverage"]["counts"]["conclusive"], 6)
                groups = report["removal_sets"]
                self.assertEqual([g["members"] for g in groups if g["status"] == "modificato"], failing)
                self.assertEqual([g["members"] for g in groups if g["status"] == "preservato"], preserved)
                drafts = report["proposed_lock_drafts"]
                self.assertEqual(len(drafts), len(preserved))
                for draft, members in zip(drafts, preserved):
                    self.assertEqual(draft["relationship"], "alternative")
                    self.assertEqual(draft["draft"]["workarounds"],
                                     [w for w in lock["workarounds"] if w["id"] not in members])
                lock_sha = keelpin.sha256_file(repo / "behavior.lock.json")
                self.assertEqual(removal.verify_delete_v2(report, lock, lock_sha, repo_root=repo,
                                                          find_links=[wheels]), [])
                for part in ("matrix", "limitations", "proposed_lock_drafts"):
                    bad = deepcopy(report)
                    if part == "proposed_lock_drafts":
                        bad[part][0]["draft"]["pinned_versions"].pop()
                    else:
                        bad[part].pop()
                    bad["evidence_core_digest"] = removal._core_digest(bad)
                    self.assertTrue(removal.verify_delete_v2(bad, lock, lock_sha), part)
                self.assertIn("input=", removal.render_brief(report))
                self.assertEqual(removal.render_markdown(report).count("<details>"), 3)

    def test_v2_default_checks_the_exact_group_of_preserving_singletons(self):
        for variant, joint_status in (("redundant", "modificato"), ("inert", "preservato")):
            with self.subTest(variant=variant):
                repo, lock, wheels = self.prepare(variant, variant=variant)
                source = repo / "consumer_app.py"
                source.write_text(source.read_text(encoding="utf-8").replace(
                    "    if enabled(variant):",
                    '    if os.environ.get("WA_C", "1") != "1":\n        return "0.00"\n    if enabled(variant):',
                ), encoding="utf-8")
                lock["workarounds"].append(workaround("c"))
                self.write_lock(repo, lock)
                code, report = self.run_v2(repo, wheels, "--jobs", "4", "--repeats", "2")
                self.assertEqual(code, 2)
                by_members = {tuple(g["members"]): g for g in report["removal_sets"]}
                joint = by_members["wa-a", "wa-b"]
                self.assertEqual(joint["status"], joint_status)
                self.assertEqual(by_members["wa-c",]["status"], "modificato")
                self.assertIn(("wa-a", "wa-b", "wa-c"), by_members)
                rows = [r for r in report["matrix"] if r["removal_set_id"] == joint["removal_set_id"]]
                self.assertEqual(len(rows), 2)
                self.assertTrue(all(r["with_observation_ref"] and r["without_observation_ref"] for r in rows))
                self.assertEqual(joint["draft_eligible"], joint_status == "preservato")
                self.assertEqual(report["execution_diagnostics"]["physical_invocations"], 24)
                lock_sha = keelpin.sha256_file(repo / "behavior.lock.json")
                self.assertEqual(removal.verify_delete_v2(report, lock, lock_sha, repo_root=repo,
                                                          find_links=[wheels]), [])
                if variant == "redundant":
                    _, serial = self.run_v2(repo, wheels, "--jobs", "1", "--repeats", "2")
                    self.assertEqual(serial["evidence_core_digest"], report["evidence_core_digest"])
                    _, explicit = self.run_v2(repo, wheels, "--remove-set", "wa-a", "--remove-set", "wa-b",
                                              "--remove-set", "wa-c")
                    self.assertEqual(len(explicit["removal_sets"]), 3)

    def test_v2_partial_scope_is_not_unverified_execution(self):
        repo, _, wheels = self.prepare("subset")
        status, report = self.run_v2(repo, wheels, "--remove-set", "wa-b,wa-a", "--supported-version", "1.9.0")
        self.assertEqual(status, 1)
        self.assertEqual(report["summary"]["overall_status"], "preservato")
        self.assertEqual(report["summary"]["check_status"], "non verificato")
        self.assertEqual(report["coverage"]["excluded"][0][-1], "1.8.3")
        self.assertEqual(report["coverage"]["unverified"], [])
        self.assertEqual(report["proposed_lock_drafts"], [])

    def test_env_algebra_and_recipe_identity(self):
        _, lock, _ = self.prepare("algebra")
        put = {"WA_A": {"op": "set", "value": ""}}
        unset = {"WA_A": {"op": "unset"}}
        keep = {"WA_A": {"op": "keep"}}
        self.assertEqual(algebra.effective_env({"WA_A": "1"}, put), {"WA_A": ""})
        self.assertEqual(algebra.effective_env({"WA_A": "1"}, unset), {})
        self.assertEqual(algebra.compose_env(put, keep, put), put)
        with self.assertRaisesRegex(algebra.CompositionError, "conflicting_env_assignments"):
            algebra.compose_env(put, unset)
        request = {"schema": algebra.PLAN_SCHEMA, "removal_sets": [
            {"members": ["wa-a"], "label": "same"}, {"members": ["wa-b"], "label": "same"},
        ]}
        plan, groups, _ = algebra.compile_plan(lock, request)
        self.assertNotEqual(groups[0]["removal_set_id"], groups[1]["removal_set_id"])
        request["selectors"] = {"wa-a": {"with": put, "without": unset}}
        changed, new_groups, _ = algebra.compile_plan(lock, request)
        self.assertNotEqual(plan["baseline_context_digest"], changed["baseline_context_digest"])
        self.assertNotEqual(groups[0]["removal_set_id"], new_groups[0]["removal_set_id"])
        request["removal_sets"][0]["members"].append("wa-a")
        with self.assertRaisesRegex(keelpin.KeelpinError, "duplicates"):
            algebra.compile_plan(lock, request)

    def test_patch_materialization_checks_overlap_and_protected_inputs(self):
        repo, lock, _ = self.prepare("patched")
        recipe = {"patch_order": "disjoint", "patches": []}
        for i, name in enumerate(("helper_a.py", "helper_b.py")):
            (repo / name).write_text("value = 1\n", encoding="utf-8")
            patch = repo / f"change-{i}.diff"
            patch.write_text("".join(unified_diff(["value = 1\n"], ["value = 0\n"],
                                                 "a/" + name, "b/" + name)), encoding="utf-8")
            recipe["patches"].append({"path": patch.name, "sha256": keelpin.sha256_file(patch)})
        original = removal.tree_manifest(repo)
        after = removal._patch_variant(repo, self.tmp / "stage", recipe, {"observe.py"}, original)
        self.assertEqual([r[0] for r in removal.tree_delta(original, after)], ["helper_a.py", "helper_b.py"])
        recipe["patches"].append(recipe["patches"][0])
        with self.assertRaisesRegex(algebra.CompositionError, "composition_requires_explicit_recipe"):
            removal._patch_variant(repo, self.tmp / "overlap", recipe, set(), original)
        with self.assertRaisesRegex(algebra.CompositionError, "variant_protected_input_changed"):
            removal._patch_variant(repo, self.tmp / "protected", recipe, {"helper_a.py"}, original)
        self.assertEqual(removal.tree_manifest(repo), original)

    def test_control_and_sentinel_are_separate_from_support(self):
        repo, _, wheels = self.prepare("activation")
        plan = self.tmp / "removal.json"
        request = {
            "schema": algebra.PLAN_SCHEMA, "removal_sets": [{"members": ["wa-a", "wa-b"]}],
            "support_versions": ["1.9.0"], "control_versions": ["1.8.3"],
            "activation_requirement": algebra.REQUIREMENT,
        }
        plan.write_text(json.dumps(request), encoding="utf-8")
        status, report = self.run_v2(repo, wheels, "--removal-plan", str(plan))
        self.assertEqual(status, 0)
        self.assertEqual(report["matrix"][0]["status"], "preservato")
        self.assertEqual(report["activation_control_matrix"][0]["status"], "modificato")
        activation = report["removal_sets"][0]["activation"]
        self.assertEqual(activation["assessment"], "witnessed_by_control_pin")
        self.assertEqual(activation["attribution"], "joint_only")
        self.assertTrue(report["proposed_lock_drafts"])

        request["control_versions"] = []
        request["sentinels"] = [{"property_id": "consumer-oracle", "entrypoint": "observe_state",
                                 "expected_with": "enabled", "expected_without": "disabled"}]
        plan.write_text(json.dumps(request), encoding="utf-8")
        status, report = self.run_v2(repo, wheels, "--removal-plan", str(plan))
        self.assertEqual(status, 0)
        self.assertEqual(report["matrix"][0]["without_value"], "2.23")
        self.assertEqual(report["sentinel_matrix"][0]["without_value"], "disabled")
        self.assertEqual(report["removal_sets"][0]["activation"]["assessment"], "witnessed_by_fixture_sentinel")

    def test_preservation_is_not_activation_when_input_or_selector_is_inert(self):
        for name, variant, amount in (("D4", "redundant", "2.224"), ("D5", "inert", "2.225")):
            with self.subTest(case=name):
                repo, _, wheels = self.prepare(name, variant=variant, amount=amount)
                status, report = self.run_v2(repo, wheels, "--require-activation", "--remove-set", "wa-a,wa-b")
                self.assertEqual(status, 1)
                self.assertEqual(report["summary"]["overall_status"], "preservato")
                self.assertEqual(report["proposed_lock_drafts"], [])
                self.assertEqual(report["removal_sets"][0]["activation"]["assessment"], "unobserved_activation")
                status, report = self.run_v2(repo, wheels, "--control-version", "1.8.3", "--remove-set", "wa-a,wa-b")
                self.assertEqual(status, 1)
                self.assertEqual(report["removal_sets"][0]["activation"]["assessment"], "control_expectation_failed")

    def test_git_variant_requires_older_oracle_and_unchanged_inputs(self):
        repo, lock, wheels = self.prepare("refs")
        git = lambda *args: subprocess.check_output(
            ["git", "-C", str(repo), "-c", "user.email=fixture@example.invalid", "-c", "user.name=Fixture",
             "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.hooksPath=" + os.devnull, *args],
            text=True,
        ).strip()
        git("init", "--quiet")
        git("add", ".")
        git("commit", "--quiet", "-m", "Pinned oracle")
        base = git("rev-parse", "HEAD")
        source = repo / "consumer_app.py"
        source.write_text(source.read_text(encoding="utf-8").replace("if enabled(variant):", "if False:"),
                          encoding="utf-8")
        git("add", "consumer_app.py")
        git("commit", "--quiet", "-m", "Remove rounding correction")
        changed = git("rev-parse", "HEAD")
        fixture = repo / "observe.py"
        fixture.write_text(fixture.read_text(encoding="utf-8") + "\n# changed oracle\n", encoding="utf-8")
        git("add", "observe.py")
        git("commit", "--quiet", "-m", "Change oracle")
        status, report = self.run_v2(repo, wheels, "--snapshot-ref", base, "--without-ref", "candidate=" + changed)
        self.assertEqual(status, 2)
        self.assertTrue(report["consumer"]["oracle_precedes_change"])
        self.assertEqual(report["removal_sets"][0]["members"], [])
        self.assertEqual(report["proposed_lock_drafts"], [])
        self.assertEqual(removal.verify_delete_v2(report, lock, keelpin.sha256_file(repo / "behavior.lock.json"),
                                                  repo_root=repo), [])
        status, report = self.run_v2(repo, wheels, "--snapshot-ref", base, "--without-ref", "HEAD")
        self.assertEqual(status, 1)
        self.assertFalse(report["consumer"]["oracle_precedes_change"])
        self.assertEqual(report["matrix"][0]["reason"], "variant_protected_input_changed")

    def test_offline_authoring_anchors_target_and_does_not_invent_oracle(self):
        repo, lock, wheels = self.prepare("authoring")
        base, candidate = lock["pinned_versions"]
        lock["pinned_versions"] = [base]
        self.write_lock(repo, lock)
        artifact = candidate["artifacts"][0]
        native = repo / "requirements.lock"
        native.write_text(f"ledgermath==1.9.0 --hash={artifact['sha256']}\n", encoding="utf-8")
        local = self.tmp / "artifact-inbox"
        local.mkdir()
        shutil.copyfile(wheels / base["artifacts"][0]["filename"], local / base["artifacts"][0]["filename"])
        cli = [sys.executable, "-B", str(SCRIPTS / "keelpin.py")]

        def run(command, *args):
            before = tree_digest(repo)
            p = subprocess.run([*cli, command, "--repo", str(repo), *args], capture_output=True, text=True, timeout=30)
            self.assertEqual(tree_digest(repo), before)
            return p

        opt = ("--find-links", str(local), "--from-native-lock", native.name)
        p = run("fetch-plan", *opt)
        self.assertEqual(p.returncode, 0, p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["missing"][0]["requirements_line"], f"ledgermath==1.9.0 --hash={artifact['sha256']}")
        self.assertEqual(report["native_lock"]["sha256"], keelpin.sha256_file(native))
        target = local / artifact["filename"]
        target.write_bytes(b"not the native lock's wheel")
        p = run("refresh-hashes", "--lock", "behavior.lock.json", "--add-version", "1.9.0", *opt)
        self.assertEqual(p.returncode, 3)
        self.assertIn("verified native-lock artifact", p.stderr)
        shutil.copyfile(wheels / target.name, target)
        p = run("refresh-hashes", "--lock", "behavior.lock.json", "--add-version", "1.9.0", *opt)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["pinned_versions"][1], candidate)
        p = run("init", "--dependency", "ledgermath", "--auto", "--find-links", str(local))
        self.assertEqual(p.returncode, 1, p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["oracle_state"], "owner_input_required")
        self.assertNotEqual(report["draft_lock"]["schema"], "keelpin.lock/1")
        self.assertIsNone(report["draft_lock"]["properties"][0]["comparison"]["expected"])
        (repo / "pyproject.toml").write_text('[project]\ndependencies = ["ledgermath>=1.9.0,<2"]\n', encoding="utf-8")
        p = run("due")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["pins_below_floor"], ["1.8.3"])

    def test_dag_shares_baselines_without_sharing_repeats(self):
        repo, _, wheels = self.prepare("dag", variant="only-a")
        status, serial = self.run_v2(repo, wheels, "--jobs", "1", "--repeats", "3")
        other_status, parallel = self.run_v2(repo, wheels, "--jobs", "4", "--repeats", "3")
        self.assertEqual((status, other_status), (2, 2))
        self.assertEqual(serial["evidence_core_digest"], parallel["evidence_core_digest"])
        self.assertEqual(parallel["execution_diagnostics"]["physical_invocations"], 24)
        for version in ("1.8.3", "1.9.0"):
            refs = {row["with_observation_ref"] for row in parallel["matrix"] if row["version"] == version}
            self.assertEqual(len(refs), 1)
            self.assertEqual(len(next(o["repeats"] for o in parallel["observations"] if o["observation_id"] in refs)), 3)
        _, serial = self.run_v2(repo, wheels, "--jobs", "1", "--fail-fast")
        status, parallel = self.run_v2(repo, wheels, "--jobs", "4", "--fail-fast")
        self.assertEqual(status, 2)
        self.assertEqual(serial["evidence_core_digest"], parallel["evidence_core_digest"])
        self.assertEqual(parallel["completion_state"], "partial")
        self.assertEqual([r["reason"] for r in parallel["matrix"][-2:]], ["skipped_fail_fast"] * 2)

    def test_action_v2_separates_behavior_check_and_authority_outputs(self):
        repo, _, wheels = self.prepare("action", variant="inert")
        action = ROOT / ".github/actions/keelpin-check/action.yml"
        script = re.search(r"<<'PY'\n([\s\S]+?)\n        PY\n", action.read_text(encoding="utf-8"))[1]
        summary, output = self.tmp / "summary", self.tmp / "outputs"
        env = os.environ | {
            "GITHUB_ACTION_PATH": str(action.parent), "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(output),
            "MODE": "delete-check", "SCHEMA_VERSION": "2", "REPO": str(repo), "LOCK": "behavior.lock.json",
            "FIND_LINKS": str(wheels), "BASE": "", "CANDIDATE": "", "BASE_VERSION": "", "CANDIDATE_VERSION": "",
            "SANDBOX": "local", "FORMAT": "md", "CACHE_DIR": str(self.tmp / "cache"),
            "REMOVE_SET": "wa-a,wa-b", "REQUIRE_ACTIVATION": "true", "PYTHONDONTWRITEBYTECODE": "1",
        }
        process = subprocess.run([sys.executable, "-I", "-B", "-c", textwrap.dedent(script)], env=env,
                                 capture_output=True, text=True, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr + process.stdout)
        outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        self.assertEqual(outputs["overall-status"], "preservato")
        self.assertEqual(outputs["check-status"], "non verificato")
        self.assertEqual(outputs["completion-state"], "completed")
        self.assertEqual(outputs["coverage-status"], "complete")
        self.assertEqual(outputs["exit-code"], "1")
        self.assertIsNone(json.loads(outputs["summary-json"])["owner_decision"])
        self.assertEqual(outputs["quantifier"], "tested_cases")
        self.assertEqual(summary.read_text(encoding="utf-8").count("<details>"), 3)
