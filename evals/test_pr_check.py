"""End-to-end tests for native Renovate/Dependabot PR entry (pr-check + action.yml)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
PY_EXAMPLE = ROOT / "examples/python-pip-upgrade"
NODE_EXAMPLE = ROOT / "examples/node-npm-upgrade"
DELETE_CASE = ROOT / "evals/fixtures/delete_check/case_01_superfluous_env_vars"
DELETE_WHEELHOUSE = ROOT / "evals/fixtures/wheelhouse"
ROOT_ACTION = ROOT / "action.yml"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Keelpin Test")
    _git(repo, "config", "user.email", "keelpin-test@example.invalid")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")


def _extract_action_script(action_path: Path) -> str:
    match = re.search(r"<<'PY'\n([\s\S]+?)\n        PY\n", action_path.read_text(encoding="utf-8"))
    if match is None:
        raise AssertionError(f"Could not extract Python block from {action_path}")
    return textwrap.dedent(match[1])


class PrCheckE2ETests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix=".pr-check-eval-", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)

    def cli(self, *args: object, env_extra: dict[str, str] | None = None, expected: int | None = None):
        env = os.environ.copy()
        for key in ("KEELPIN_EDITION", "KEELPIN_FIND_LINKS", "PIP_FIND_LINKS", "KEELPIN_CACHE_DIR", "RUNNER_TEMP"):
            env.pop(key, None)
        env.update(TMPDIR=str(self.work), PYTHONDONTWRITEBYTECODE="1", NODE_DISABLE_COMPILE_CACHE="1")
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/keelpin.py"), *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=180,
        )
        if expected is not None:
            self.assertEqual(proc.returncode, expected, proc.stderr + proc.stdout)
        return proc

    def _make_python_pr_repo(self, name: str, base_ver: str, cand_ver: str, *, comparison_mode: str = "exact_match") -> Path:
        repo = self.work / name
        shutil.copytree(PY_EXAMPLE, repo, ignore=shutil.ignore_patterns("wheelhouse", "packages"))
        # Renovate/Dependabot pattern: pyproject.toml uses a range while requirements.txt pins the exact version.
        pyproject = repo / "pyproject.toml"
        pyproject.write_text(
            pyproject.read_text(encoding="utf-8").replace("invoice-calc==1.0.0", "invoice-calc>=1.0.0,<2.0.0"),
            encoding="utf-8",
        )
        req = repo / "requirements.txt"
        req.write_text(f"invoice-calc=={base_ver}\n", encoding="utf-8")
        if comparison_mode == "equal_observation":
            fixture = repo / "keelpin_fixtures/check_vat_tie.py"
            fixture.write_text(
                "from vat_service import compute_vat\n"
                "def observe(inputs):\n"
                "    return {'ok': True, 'observed': {'vat_eur': str(compute_vat(inputs['net_eur'], inputs['vat_rate']))}, 'detail': 'ok'}\n",
                encoding="utf-8",
            )
            import hashlib
            fix_sha = "sha256:" + hashlib.sha256(fixture.read_bytes()).hexdigest()
            lock_path = repo / "behavior.lock.json"
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            lock["properties"][0]["fixture"]["sha256"] = fix_sha
            lock["properties"][0]["comparison"] = {"mode": "equal_observation"}
            lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        _init_git_repo(repo)
        # Candidate commit: Dependabot/Renovate bumps requirements.txt only.
        req.write_text(f"invoice-calc=={cand_ver}\n", encoding="utf-8")
        _git(repo, "add", "requirements.txt")
        _git(repo, "commit", "-q", "-m", f"chore(deps): bump invoice-calc from {base_ver} to {cand_ver}")
        return repo

    def test_pr_upgrade_regression_changed_preserved_and_cache_reuse(self):
        # (a) Regression confirmed (exact_match lock violation on 1.0.0 -> 1.0.1) via RUNNER_TEMP staging cache.
        repo_reg = self._make_python_pr_repo("pr-regression", "1.0.0", "1.0.1", comparison_mode="exact_match")
        runner_temp = self.work / "runner-temp"
        staged = runner_temp / "keelpin-artifacts"
        shutil.copytree(PY_EXAMPLE / "wheelhouse", staged)
        cache_dir = runner_temp / "keelpin-cache"
        cache_dir.mkdir(parents=True)

        proc_reg = self.cli(
            "pr-check", "--repo", repo_reg, "--lock", "behavior.lock.json",
            "--base", "HEAD^", "--candidate", "HEAD", "--json",
            env_extra={"RUNNER_TEMP": str(runner_temp)}, expected=2,
        )
        reg = json.loads(proc_reg.stdout)
        self.assertEqual(reg["schema"], "keelpin.pr-check/1")
        self.assertEqual(reg["outcome"], "regression_confirmed")
        self.assertEqual(reg["exit_code"], 2)
        self.assertEqual(reg["summary"]["overall_status"], "modificato")
        self.assertIsNone(reg["owner_decision"])
        self.assertEqual(reg["action_authority"], "none")
        self.assertEqual(reg["scope"]["quantifier"], "tested_cases")
        self.assertEqual(reg["scope"]["base_version"], "1.0.0")
        self.assertEqual(reg["scope"]["candidate_version"], "1.0.1")
        self.assertIn("requirements.txt", reg["scope"]["changed_lockfiles"])
        self.assertTrue(reg["staging"]["artifact_cache_reused"])

        # (b) Behavioral shift without regression (equal_observation -> outcome == "changed", distinct from regression_confirmed).
        repo_shift = self._make_python_pr_repo("pr-changed", "1.0.0", "1.0.1", comparison_mode="equal_observation")
        proc_shift = self.cli(
            "pr-check", "--repo", repo_shift, "--lock", "behavior.lock.json",
            "--artifact-cache", staged, "--cache-dir", cache_dir,
            "--base", "HEAD^", "--candidate", "HEAD", "--json", expected=2,
        )
        shift = json.loads(proc_shift.stdout)
        self.assertEqual(shift["outcome"], "changed")
        self.assertEqual(shift["summary"]["overall_status"], "modificato")
        self.assertTrue(shift["staging"]["env_cache_reused"])

        # (c) Preserved upgrade (1.0.0 -> 1.0.2).
        repo_ok = self._make_python_pr_repo("pr-preserved", "1.0.0", "1.0.2")
        proc_ok = self.cli(
            "pr-check", "--repo", repo_ok, "--lock", "behavior.lock.json",
            "--artifact-cache", staged, "--cache-dir", cache_dir,
            "--base", "HEAD^", "--candidate", "HEAD", "--json", expected=0,
        )
        ok = json.loads(proc_ok.stdout)
        self.assertEqual(ok["outcome"], "preserved")
        self.assertEqual(ok["summary"]["overall_status"], "preservato")

    def test_pr_upgrade_missing_artifact_never_turns_green_cli_and_action(self):
        repo = self._make_python_pr_repo("pr-missing-artifact", "1.0.0", "1.0.1")

        # Variant 1: empty artifact cache -> CLI exits 1 (env_unavailable), NEVER 0!
        empty_cache = self.work / "empty-artifacts"
        empty_cache.mkdir()
        proc_empty = self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", empty_cache, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=1,
        )
        empty_report = json.loads(proc_empty.stdout)
        self.assertEqual(empty_report["outcome"], "env_unavailable")
        self.assertEqual(empty_report["summary"]["overall_status"], "non verificato")
        self.assertIsNone(empty_report["owner_decision"])
        self.assertEqual(empty_report["action_authority"], "none")

        # Variant 2: partial wheelhouse (base wheel present, candidate wheel missing) -> CLI exits 1 (env_unavailable), NEVER 0!
        partial = self.work / "partial-wheelhouse"
        partial.mkdir()
        shutil.copy2(PY_EXAMPLE / "wheelhouse/invoice_calc-1.0.0-py3-none-any.whl", partial)
        proc_partial = self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", partial, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=1,
        )
        partial_report = json.loads(proc_partial.stdout)
        self.assertEqual(partial_report["outcome"], "env_unavailable")
        self.assertIn("artifact_missing", partial_report["summary"]["reasons"])

        # Variant 3: root action.yml with mode=pr-check on missing artifact MUST exit non-zero (NEVER green)!
        script = _extract_action_script(ROOT_ACTION)
        summary, output = self.work / "action-summary.md", self.work / "action-output.txt"
        base_env = {
            **os.environ,
            "GITHUB_ACTION_PATH": str(ROOT),
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_OUTPUT": str(output),
            "MODE": "pr-check",
            "REPO": str(repo),
            "LOCK": "behavior.lock.json",
            "FIND_LINKS": "",
            "ARTIFACT_CACHE": str(partial),
            "BASE": "HEAD^",
            "CANDIDATE": "HEAD",
            "BASE_VERSION": "",
            "CANDIDATE_VERSION": "",
            "SCHEMA_VERSION": "1",
            "REMOVAL_PLAN": "",
            "REMOVE_SET": "",
            "SNAPSHOT_REF": "",
            "WITHOUT_REF": "",
            "CONTROL_VERSION": "",
            "REQUIRE_ACTIVATION": "false",
            "FAIL_ON_CHANGE": "false",
            "SANDBOX": "local",
            "FORMAT": "md",
            "CACHE_DIR": str(self.work / "action-cache"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        action_missing = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            env=base_env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(action_missing.returncode, 1, action_missing.stderr + action_missing.stdout)
        handles = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        self.assertEqual(handles["outcome"], "env_unavailable")
        self.assertEqual(handles["overall-status"], "non verificato")
        self.assertEqual(handles["owner-decision"], "null")
        self.assertEqual(handles["action-authority"], "none")

        # Variant 4: root action.yml with full wheelhouse reports observed regression cleanly.
        output.unlink()
        action_changed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script],
            env=base_env | {"ARTIFACT_CACHE": str(PY_EXAMPLE / "wheelhouse")},
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(action_changed.returncode, 0, action_changed.stderr + action_changed.stdout)
        handles = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        self.assertEqual(handles["outcome"], "regression_confirmed")
        self.assertEqual(handles["exit-code"], "2")
        self.assertEqual(handles["overall-status"], "modificato")

    @unittest.skipUnless(shutil.which("node") and shutil.which("npm"), "Node and npm required")
    def test_pr_upgrade_node_package_lock_diff(self):
        repo = self.work / "node-pr"
        shutil.copytree(NODE_EXAMPLE, repo, ignore=shutil.ignore_patterns("tarballs", "packages"))
        pkg_path = repo / "package.json"
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        pkg["dependencies"]["taxround"] = "^1.0.0"
        pkg_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")
        lock_npm = repo / "package-lock.json"
        lock_npm.write_text(json.dumps({
            "name": "node-pr", "lockfileVersion": 3,
            "packages": {"": {"dependencies": {"taxround": "^1.0.0"}}, "node_modules/taxround": {"version": "1.0.0"}},
        }, indent=2) + "\n", encoding="utf-8")
        _init_git_repo(repo)
        lock_npm.write_text(json.dumps({
            "name": "node-pr", "lockfileVersion": 3,
            "packages": {"": {"dependencies": {"taxround": "^1.0.0"}}, "node_modules/taxround": {"version": "1.0.1"}},
        }, indent=2) + "\n", encoding="utf-8")
        _git(repo, "add", "package-lock.json")
        _git(repo, "commit", "-q", "-m", "chore(deps): bump taxround to 1.0.1 in package-lock.json")

        proc = self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", NODE_EXAMPLE / "tarballs",
            "--base", "HEAD^", "--candidate", "HEAD", "--json", expected=2,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["outcome"], "regression_confirmed")
        self.assertEqual(payload["scope"]["base_version"], "1.0.0")
        self.assertEqual(payload["scope"]["candidate_version"], "1.0.1")
        self.assertIn("package-lock.json", payload["scope"]["changed_lockfiles"])

    def test_pr_check_with_optional_compound_removal(self):
        repo = self.work / "pr-compound-removal"
        shutil.copytree(DELETE_CASE, repo)
        req = repo / "requirements.txt"
        req.write_text("ledgermath==1.8.2\n", encoding="utf-8")
        _init_git_repo(repo)
        # Bump ledgermath from 1.8.2 -> 1.9.0 in requirements.txt while pyproject.toml keeps its range.
        req.write_text("ledgermath==1.9.0\n", encoding="utf-8")
        _git(repo, "add", "requirements.txt")
        _git(repo, "commit", "-q", "-m", "chore(deps): bump ledgermath to 1.9.0 and test workaround removal")

        proc = self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", DELETE_WHEELHOUSE,
            "--base", "HEAD^", "--candidate", "HEAD",
            "--remove-set", "wa-legacy-rounding-fallback", "--json", expected=0,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["outcome"], "preserved")
        self.assertEqual(payload["summary"]["compare_status"], "preservato")
        self.assertEqual(payload["summary"]["removal_status"], "preservato")
        self.assertEqual(payload["removal"]["schema"], "keelpin.delete-check/2")


if __name__ == "__main__":
    unittest.main()
