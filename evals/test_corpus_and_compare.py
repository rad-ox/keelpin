"""Unit and integration tests for Keelpin Slice 0 corpus + Slice 1 deterministic engine."""

from __future__ import annotations

import copy
import hashlib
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
KEELPIN = SCRIPTS / "keelpin.py"
WHEEL_BUILDER = SCRIPTS / "build_fixture_wheels.py"
CORPUS_DIR = ROOT / "evals" / "fixtures" / "corpus"
WHEELHOUSE = ROOT / "evals" / "fixtures" / "wheelhouse"
GOLD_PATH = ROOT / "evals" / "gold" / "expected_outcomes.json"
EXAMPLE_DIR = ROOT / "examples" / "python-pip-upgrade"
EXAMPLE_WHEELHOUSE = EXAMPLE_DIR / "wheelhouse"
EXAMPLE_REPORT = ROOT / "examples" / "compare-report.example.json"

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import keelpin  # noqa: E402


_SUITE_CACHE_TMP = tempfile.TemporaryDirectory(prefix="keelpin_test_cache_")
SUITE_CACHE_DIR = Path(_SUITE_CACHE_TMP.name)


def tearDownModule() -> None:
    _SUITE_CACHE_TMP.cleanup()


def run_keelpin(*args: object, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(KEELPIN), *(str(a) for a in args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=90,
    )


def run_ordinary_suite_for_lock_version(
    consumer_dir: Path,
    lock_data: dict,
    version: str,
    wheelhouse: Path,
    suite_rel: str,
) -> subprocess.CompletedProcess[str]:
    """Install target + transitive + base-env wheels in an isolated venv and run ordinary tests."""
    dep_name = lock_data["dependency"]["name"]
    env_cfg = lock_data["environments"][0]
    env_id = env_cfg["id"]
    pv = next(p for p in lock_data["pinned_versions"] if p["version"] == version)
    art = next(a for a in pv["artifacts"] if a["environment"] == env_id)

    pinned_wheels: list[tuple[str, str, str]] = [(dep_name, version, art["sha256"])]
    for d in pv.get("dependencies", []):
        if d["environment"] == env_id:
            pinned_wheels.append((d["name"], d["version"], d["sha256"]))
    for ba in env_cfg.get("base_artifacts", []):
        pinned_wheels.append((ba["name"], ba["version"], ba["sha256"]))

    base_req_lines: list[str] = []
    base_req_sha = ""
    if "base_requirements" in env_cfg:
        brp = consumer_dir / env_cfg["base_requirements"]["path"]
        ok_br, parsed_lines, err_br = keelpin.parse_and_validate_base_requirements(brp, dep_name)
        if not ok_br:
            raise AssertionError(f"invalid base_requirements: {err_br}")
        base_req_lines = parsed_lines
        base_req_sha = keelpin.sha256_file(brp)

    cache_key = hashlib.sha256(
        keelpin.canonical_json({"wheels": sorted(pinned_wheels), "br": base_req_sha, "py": sys.version}).encode()
    ).hexdigest()[:32]

    with tempfile.TemporaryDirectory(prefix="keelpin_ord_") as tmp:
        scratch = Path(tmp)
        venv_dir = scratch / "venv"
        ok, vpy, err, _hit = keelpin.prepare_isolated_venv(
            venv_dir=venv_dir,
            scratch_root=scratch,
            pinned_wheels=pinned_wheels,
            find_links=[wheelhouse],
            base_req_lines=base_req_lines,
            timeout_seconds=90,
            cache_dir=SUITE_CACHE_DIR,
            cache_key=cache_key,
        )
        if not ok or vpy is None:
            raise AssertionError(f"failed to setup venv for {dep_name}=={version}: {err}")
        stage = scratch / "consumer"
        shutil.copytree(consumer_dir, stage, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        env = keelpin.build_scrubbed_env(scratch)
        env["PYTHONPATH"] = str(stage)
        return subprocess.run(
            [str(vpy), str(stage / suite_rel)],
            cwd=stage,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )


def write_lock_with_updated_hashes(
    case_dir: Path,
    lock: dict,
    *,
    update_fixtures: bool = True,
) -> Path:
    if update_fixtures:
        for prop in lock["properties"]:
            fp = case_dir / prop["fixture"]["path"]
            if fp.is_file():
                prop["fixture"]["sha256"] = keelpin.sha256_file(fp)
    lock_path = case_dir / "behavior.lock.json"
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    return lock_path


class WheelReproducibilityTests(unittest.TestCase):
    def test_all_fixture_and_example_wheels_reproduce_bit_for_bit(self):
        res = subprocess.run(
            [sys.executable, "-B", str(WHEEL_BUILDER), "--root", str(ROOT), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        self.assertIn("OK   evals/fixtures/wheelhouse/configparse-1.4.0-py3-none-any.whl", res.stdout)
        self.assertIn("OK   examples/python-pip-upgrade/wheelhouse/invoice_calc-1.0.0-py3-none-any.whl", res.stdout)


class CorpusEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gold = keelpin.load_strict_json(GOLD_PATH.read_text(encoding="utf-8"))

    def test_all_ten_corpus_cases_match_gold_with_green_ordinary_suites(self):
        cases = self.gold["cases"]
        self.assertEqual(len(cases), 10)

        for case_id, expected in sorted(cases.items()):
            with self.subTest(case=case_id):
                case_dir = CORPUS_DIR / case_id
                meta = keelpin.load_strict_json((case_dir / "case_meta.json").read_text(encoding="utf-8"))
                lock_data, _ = keelpin.load_lock_file(case_dir / "behavior.lock.json")

                before_tree = keelpin.compute_directory_tree_sha256(case_dir)
                self.assertFalse((case_dir / ".drift").exists())

                # 1. Verify ordinary suite + schema tests are GREEN on BOTH base and candidate
                if expected["ordinary_suite_must_pass_on_both"]:
                    suite_rel = meta["ordinary_suite_cmd"][0]
                    for ver in (meta["base_version"], meta["candidate_version"]):
                        ord_res = run_ordinary_suite_for_lock_version(
                            case_dir, lock_data, ver, WHEELHOUSE, suite_rel
                        )
                        self.assertEqual(
                            ord_res.returncode,
                            0,
                            f"{case_id} ordinary suite failed on {ver}:\n{ord_res.stdout}\n{ord_res.stderr}",
                        )

                # 2. Run keelpin compare (JSON to stdout)
                res = run_keelpin(
                    "compare",
                    "--repo",
                    case_dir,
                    "--lock",
                    "behavior.lock.json",
                    "--find-links",
                    WHEELHOUSE,
                    "--cache-dir",
                    SUITE_CACHE_DIR,
                    "--base-version",
                    meta["base_version"],
                    "--candidate-version",
                    meta["candidate_version"],
                    "--format",
                    "json",
                )
                self.assertEqual(res.returncode, expected["expected_exit_code"], res.stderr or res.stdout)
                self.assertEqual(res.stderr, "")

                report = keelpin.load_strict_json(res.stdout)
                self.assertEqual(report["schema"], "keelpin.compare/1")
                self.assertIsNone(report["owner_decision"])
                self.assertEqual(report["action_authority"], "none")
                self.assertEqual(report["disposition"], "ephemeral")
                self.assertEqual(report["scope"]["quantifier"], "tested_cases")
                self.assertEqual(report["summary"]["overall_status"], expected["expected_overall_status"])
                self.assertEqual(report["completion_state"], expected["expected_completion_state"])
                self.assertTrue(report["verifier"]["checked"])
                self.assertTrue(report["verifier"]["ok"])

                rows_by_prop = {r["property_id"]: r for r in report["matrix"]}
                self.assertEqual(set(rows_by_prop.keys()), set(expected["expected_cells"].keys()))
                for prop_id, exp_cell in expected["expected_cells"].items():
                    row = rows_by_prop[prop_id]
                    self.assertEqual(row["status"], exp_cell["status"])
                    self.assertEqual(row["change_kind"], exp_cell["change_kind"])
                    self.assertEqual(row["reason"], exp_cell["reason"])

                # 3. Standalone native verify on emitted JSON report
                with tempfile.TemporaryDirectory() as tmp:
                    rep_file = Path(tmp) / "report.json"
                    rep_file.write_text(res.stdout, encoding="utf-8")
                    ver_res = run_keelpin(
                        "verify",
                        "--report",
                        rep_file,
                        "--lock",
                        case_dir / "behavior.lock.json",
                        "--repo",
                        case_dir,
                        "--find-links",
                        WHEELHOUSE,
                        "--json",
                    )
                    self.assertEqual(ver_res.returncode, 0, ver_res.stderr or ver_res.stdout)
                    ver_json = keelpin.load_strict_json(ver_res.stdout)
                    self.assertTrue(ver_json["ok"])
                    self.assertIsNone(ver_json["owner_decision"])

                # 4. Read-only guarantee: consumer checkout completely untouched
                after_tree = keelpin.compute_directory_tree_sha256(case_dir)
                self.assertEqual(before_tree, after_tree)

    def test_determinism_two_replays_identical_json_and_markdown(self):
        for case_id, v1, v2, expected_rc in (
            ("case_01_yaml_bool_coercion", "1.4.0", "1.4.1", 2),
            ("case_07_compat_patch_perf", "1.3.0", "1.3.1", 0),
        ):
            case_dir = CORPUS_DIR / case_id
            for fmt in ("json", "md"):
                with self.subTest(case=case_id, format=fmt):
                    r1 = run_keelpin(
                        "compare",
                        "--repo",
                        case_dir,
                        "--lock",
                        "behavior.lock.json",
                        "--find-links",
                        WHEELHOUSE,
                        "--cache-dir",
                        SUITE_CACHE_DIR,
                        "--base-version",
                        v1,
                        "--candidate-version",
                        v2,
                        "--format",
                        fmt,
                    )
                    r2 = run_keelpin(
                        "compare",
                        "--repo",
                        case_dir,
                        "--lock",
                        "behavior.lock.json",
                        "--find-links",
                        WHEELHOUSE,
                        "--cache-dir",
                        SUITE_CACHE_DIR,
                        "--base-version",
                        v1,
                        "--candidate-version",
                        v2,
                        "--format",
                        fmt,
                    )
                    self.assertEqual(r1.returncode, expected_rc)
                    self.assertEqual(r2.returncode, expected_rc)
                    self.assertEqual(r1.stdout, r2.stdout)
                    self.assertNotIn("/tmp/", r1.stdout)
                    self.assertNotIn("keelpin_tmp_", r1.stdout)


class GitBumpModeAndAttributionTests(unittest.TestCase):
    def _git(self, repo: Path, *args: str) -> str:
        res = subprocess.run(
            [
                "git",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        return res.stdout.strip()

    def test_git_base_candidate_clean_bump_and_unattributable_consumer_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "consumer_git"
            shutil.copytree(CORPUS_DIR / "case_03_rounding_half_even", repo)
            self._git(repo, "init", "--quiet", "--template=")
            self._git(repo, "add", ".")
            self._git(
                repo,
                "-c",
                "user.name=Keelpin Test",
                "-c",
                "user.email=keelpin@example.invalid",
                "commit",
                "-qm",
                "Base ledgermath 1.8.2",
            )
            c1 = self._git(repo, "rev-parse", "HEAD")

            # Commit 2: dependency-only bump in pyproject.toml (1.8.2 -> 1.8.3)
            pp = repo / "pyproject.toml"
            pp.write_text(pp.read_text(encoding="utf-8").replace("1.8.2", "1.8.3"), encoding="utf-8")
            self._git(repo, "add", "pyproject.toml")
            self._git(
                repo,
                "-c",
                "user.name=Keelpin Test",
                "-c",
                "user.email=keelpin@example.invalid",
                "commit",
                "-qm",
                "Bump ledgermath to 1.8.3",
            )
            c2 = self._git(repo, "rev-parse", "HEAD")

            res = run_keelpin(
                "compare",
                "--repo",
                repo,
                "--base",
                "HEAD^",
                "--candidate",
                "HEAD",
                "--lock",
                "behavior.lock.json",
                "--find-links",
                WHEELHOUSE,
                "--cache-dir",
                SUITE_CACHE_DIR,
                "--json",
            )
            self.assertEqual(res.returncode, 2, res.stderr or res.stdout)
            report = keelpin.load_strict_json(res.stdout)
            self.assertEqual(report["consumer"]["snapshot_kind"], "git_commit")
            self.assertEqual(report["consumer"]["base_snapshot"], c1)
            self.assertEqual(report["consumer"]["candidate_snapshot"], c2)
            self.assertTrue(report["attribution"]["clean"])
            self.assertEqual(report["attribution"]["dependency_manifest_changes"], ["pyproject.toml"])
            self.assertEqual(report["attribution"]["non_dependency_changes"], [])
            self.assertEqual(report["matrix"][0]["status"], "modificato")
            self.assertEqual(report["matrix"][0]["change_kind"], "regression")
            self.assertEqual(self._git(repo, "status", "--porcelain"), "")
            self.assertFalse((repo / ".drift").exists())

            # Commit 3: consumer code ALSO changes alongside bump -> unattributable!
            app = repo / "consumer_app.py"
            app.write_text(app.read_text(encoding="utf-8") + "\n# unrelated consumer edit\n", encoding="utf-8")
            self._git(repo, "add", "consumer_app.py")
            self._git(
                repo,
                "-c",
                "user.name=Keelpin Test",
                "-c",
                "user.email=keelpin@example.invalid",
                "commit",
                "-qm",
                "Edit consumer_app.py",
            )
            res_unattr = run_keelpin(
                "compare",
                "--repo",
                repo,
                "--base",
                c1,
                "--candidate",
                "HEAD",
                "--lock",
                "behavior.lock.json",
                "--find-links",
                WHEELHOUSE,
                "--json",
            )
            self.assertEqual(res_unattr.returncode, 1, res_unattr.stderr or res_unattr.stdout)
            rep_unattr = keelpin.load_strict_json(res_unattr.stdout)
            self.assertFalse(rep_unattr["attribution"]["clean"])
            self.assertEqual(rep_unattr["attribution"]["non_dependency_changes"], ["consumer_app.py"])
            self.assertEqual(rep_unattr["summary"]["overall_status"], "non verificato")
            self.assertEqual(rep_unattr["completion_state"], "safely_aborted")
            self.assertEqual(rep_unattr["matrix"][0]["status"], "non verificato")
            self.assertEqual(rep_unattr["matrix"][0]["reason"], "unattributable_consumer_change")


class FailClosedAndEdgeCaseTests(unittest.TestCase):
    def _copy_case(self, tmp: Path, case_id: str, dest_name: str | None = None) -> Path:
        dst = tmp / (dest_name or case_id)
        shutil.copytree(CORPUS_DIR / case_id, dst)
        return dst

    def test_fixture_digest_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = self._copy_case(Path(tmp), "case_03_rounding_half_even")
            fix = case_dir / "keelpin_fixtures" / "check_half_up.py"
            fix.write_text(fix.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            res = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                WHEELHOUSE,
                "--base-version",
                "1.8.2",
                "--candidate-version",
                "1.8.3",
                "--json",
            )
            self.assertEqual(res.returncode, 1)
            rep = keelpin.load_strict_json(res.stdout)
            self.assertEqual(rep["matrix"][0]["status"], "non verificato")
            self.assertEqual(rep["matrix"][0]["reason"], "fixture_digest_mismatch")
            self.assertFalse(rep["matrix"][0]["fixture"]["verified"])

    def test_artifact_digest_mismatch_and_missing_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            case_dir = self._copy_case(tpath, "case_03_rounding_half_even")
            bad_wh = tpath / "bad_wh"
            bad_wh.mkdir()
            shutil.copy2(WHEELHOUSE / "ledgermath-1.8.2-py3-none-any.whl", bad_wh)
            # Missing candidate wheel
            res_miss = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                bad_wh,
                "--base-version",
                "1.8.2",
                "--candidate-version",
                "1.8.3",
                "--json",
            )
            self.assertEqual(res_miss.returncode, 1)
            rep_miss = keelpin.load_strict_json(res_miss.stdout)
            self.assertEqual(rep_miss["matrix"][0]["reason"], "artifact_missing")

            # Tampered wheel bytes -> digest mismatch
            (bad_wh / "ledgermath-1.8.3-py3-none-any.whl").write_bytes(b"corrupted-not-a-wheel")
            res_bad = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                bad_wh,
                "--base-version",
                "1.8.2",
                "--candidate-version",
                "1.8.3",
                "--json",
            )
            self.assertEqual(res_bad.returncode, 1)
            rep_bad = keelpin.load_strict_json(res_bad.stdout)
            self.assertEqual(rep_bad["matrix"][0]["reason"], "artifact_digest_mismatch")

            # Corrupted wheel whose hash matches lock -> pip env_setup_failed
            corrupt_sha = keelpin.sha256_file(bad_wh / "ledgermath-1.8.3-py3-none-any.whl")
            lock = keelpin.load_strict_json((case_dir / "behavior.lock.json").read_text(encoding="utf-8"))
            lock["pinned_versions"][1]["artifacts"][0]["sha256"] = corrupt_sha
            write_lock_with_updated_hashes(case_dir, lock, update_fixtures=False)
            res_setup = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                bad_wh,
                "--base-version",
                "1.8.2",
                "--candidate-version",
                "1.8.3",
                "--json",
            )
            self.assertEqual(res_setup.returncode, 1)
            rep_setup = keelpin.load_strict_json(res_setup.stdout)
            self.assertEqual(rep_setup["matrix"][0]["status"], "non verificato")
            self.assertEqual(rep_setup["matrix"][0]["reason"], "env_setup_failed")

    def test_two_identical_failures_never_promote_to_preservato(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = self._copy_case(Path(tmp), "case_08_compat_minor_additive")
            lock = keelpin.load_strict_json((case_dir / "behavior.lock.json").read_text(encoding="utf-8"))
            # Expect an impossible value so BOTH 1.8.2 and 1.9.0 return identical failing observations
            lock["properties"] = [lock["properties"][0]]
            lock["properties"][0]["comparison"]["expected"] = {"formatted": "999.99"}
            write_lock_with_updated_hashes(case_dir, lock, update_fixtures=False)
            res = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                WHEELHOUSE,
                "--cache-dir",
                SUITE_CACHE_DIR,
                "--base-version",
                "1.8.2",
                "--candidate-version",
                "1.9.0",
                "--json",
            )
            self.assertEqual(res.returncode, 1)
            rep = keelpin.load_strict_json(res.stdout)
            self.assertEqual(rep["matrix"][0]["status"], "non verificato")
            self.assertEqual(rep["matrix"][0]["reason"], "baseline_not_demonstrated")
            self.assertIs(rep["matrix"][0]["base"]["holds"], False)
            self.assertIs(rep["matrix"][0]["candidate"]["holds"], False)

    def test_improvement_distinguished_from_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = self._copy_case(Path(tmp), "case_03_rounding_half_even")
            lock = keelpin.load_strict_json((case_dir / "behavior.lock.json").read_text(encoding="utf-8"))
            # Compare broken 1.8.3 (base) -> fixed 1.9.0 (candidate)
            lock["pinned_versions"].append(
                {
                    "version": "1.9.0",
                    "artifacts": [
                        {
                            "environment": "py3-any",
                            "filename": "ledgermath-1.9.0-py3-none-any.whl",
                            "sha256": keelpin.sha256_file(WHEELHOUSE / "ledgermath-1.9.0-py3-none-any.whl"),
                        }
                    ],
                }
            )
            write_lock_with_updated_hashes(case_dir, lock, update_fixtures=False)
            res = run_keelpin(
                "compare",
                "--repo",
                case_dir,
                "--lock",
                "behavior.lock.json",
                "--find-links",
                WHEELHOUSE,
                "--cache-dir",
                SUITE_CACHE_DIR,
                "--base-version",
                "1.8.3",
                "--candidate-version",
                "1.9.0",
                "--json",
            )
            self.assertEqual(res.returncode, 2)
            rep = keelpin.load_strict_json(res.stdout)
            self.assertEqual(rep["matrix"][0]["status"], "modificato")
            self.assertEqual(rep["matrix"][0]["change_kind"], "improvement")
            self.assertEqual(rep["matrix"][0]["reason"], "property_now_satisfied")

    def test_timeout_network_block_and_unstable_fixture_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            # 1. Timeout
            d_to = self._copy_case(tpath, "case_08_compat_minor_additive", "case_timeout")
            fix_to = d_to / "keelpin_fixtures" / "check_half_up.py"
            fix_to.write_text("import time\ndef observe(inputs):\n    time.sleep(5)\n    return {'formatted': '2.23'}\n", encoding="utf-8")
            lock_to = keelpin.load_strict_json((d_to / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_to["properties"] = [lock_to["properties"][0]]
            write_lock_with_updated_hashes(d_to, lock_to)
            r_to = run_keelpin(
                "compare", "--repo", d_to, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.8.2", "--candidate-version", "1.9.0", "--timeout", "1", "--json",
            )
            self.assertEqual(r_to.returncode, 1)
            self.assertEqual(keelpin.load_strict_json(r_to.stdout)["matrix"][0]["reason"], "fixture_timeout")

            # 2. Network egress blocked
            d_net = self._copy_case(tpath, "case_08_compat_minor_additive", "case_net")
            fix_net = d_net / "keelpin_fixtures" / "check_half_up.py"
            fix_net.write_text(
                "import socket\ndef observe(inputs):\n    socket.create_connection(('127.0.0.1', 80), timeout=1)\n    return {'formatted': '2.23'}\n",
                encoding="utf-8",
            )
            lock_net = keelpin.load_strict_json((d_net / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_net["properties"] = [lock_net["properties"][0]]
            write_lock_with_updated_hashes(d_net, lock_net)
            r_net = run_keelpin(
                "compare", "--repo", d_net, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.8.2", "--candidate-version", "1.9.0", "--json",
            )
            self.assertEqual(r_net.returncode, 1)
            self.assertEqual(keelpin.load_strict_json(r_net.stdout)["matrix"][0]["reason"], "network_blocked")

            # 3. Unstable observation across --repeats 2
            d_flaky = self._copy_case(tpath, "case_08_compat_minor_additive", "case_flaky")
            fix_flaky = d_flaky / "keelpin_fixtures" / "check_half_up.py"
            fix_flaky.write_text(
                "import os\ndef observe(inputs):\n    return {'formatted': str(os.getpid())}\n",
                encoding="utf-8",
            )
            lock_flaky = keelpin.load_strict_json((d_flaky / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_flaky["properties"] = [lock_flaky["properties"][0]]
            write_lock_with_updated_hashes(d_flaky, lock_flaky)
            r_flaky = run_keelpin(
                "compare", "--repo", d_flaky, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.8.2", "--candidate-version", "1.9.0", "--repeats", "2", "--json",
            )
            self.assertEqual(r_flaky.returncode, 1)
            self.assertEqual(keelpin.load_strict_json(r_flaky.stdout)["matrix"][0]["reason"], "observation_unstable")

    def test_unknown_schema_delete_check_and_output_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            bad_lock = tpath / "bad.lock.json"
            bad_lock.write_text(json.dumps({"schema": "keelpin.lock/99"}), encoding="utf-8")
            r_schema = run_keelpin("validate-lock", "--lock", bad_lock)
            self.assertEqual(r_schema.returncode, 2)
            self.assertIn("unsupported schema version", r_schema.stdout)

            r_cmp_schema = run_keelpin(
                "compare", "--repo", CORPUS_DIR / "case_01_yaml_bool_coercion",
                "--lock", bad_lock, "--find-links", WHEELHOUSE,
                "--base-version", "1.4.0", "--candidate-version", "1.4.1",
            )
            self.assertEqual(r_cmp_schema.returncode, 3)

            r_del = run_keelpin("delete-check")
            self.assertEqual(r_del.returncode, 3)
            self.assertIn("required", r_del.stderr)
            for flag in ("--repo", "--lock", "--find-links"):
                self.assertIn(flag, r_del.stderr)

            # Refuse writing --out anywhere inside --repo (P1 #4)
            repo_out = CORPUS_DIR / "case_07_compat_patch_perf" / "report.json"
            r_out_inside = run_keelpin(
                "compare", "--repo", CORPUS_DIR / "case_07_compat_patch_perf",
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--base-version", "1.3.0", "--candidate-version", "1.3.1",
                "--out", repo_out,
            )
            self.assertEqual(r_out_inside.returncode, 3)
            self.assertIn("inside the consumer repository", r_out_inside.stderr)

            # Refuse --cache-dir inside --repo
            r_cache_inside = run_keelpin(
                "compare", "--repo", CORPUS_DIR / "case_07_compat_patch_perf",
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--base-version", "1.3.0", "--candidate-version", "1.3.1",
                "--cache-dir", CORPUS_DIR / "case_07_compat_patch_perf" / ".cache",
            )
            self.assertEqual(r_cache_inside.returncode, 3)
            self.assertIn("inside the consumer repository", r_cache_inside.stderr)

            # Refuse overwriting external lockfile even with --force
            ext_lock = tpath / "ext.lock.json"
            shutil.copy2(CORPUS_DIR / "case_07_compat_patch_perf" / "behavior.lock.json", ext_lock)
            r_overwrite_lock = run_keelpin(
                "compare", "--repo", CORPUS_DIR / "case_07_compat_patch_perf",
                "--lock", ext_lock, "--find-links", WHEELHOUSE,
                "--base-version", "1.3.0", "--candidate-version", "1.3.1",
                "--out", ext_lock, "--force",
            )
            self.assertEqual(r_overwrite_lock.returncode, 3)
            self.assertIn("lockfile", r_overwrite_lock.stderr)

    def test_dns_egress_blocked_and_base_false_candidate_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            # DNS getaddrinfo egress must be blocked (P1 #6)
            d_dns = self._copy_case(tpath, "case_08_compat_minor_additive", "case_dns")
            fix_dns = d_dns / "keelpin_fixtures" / "check_half_up.py"
            fix_dns.write_text(
                "import socket\ndef observe(inputs):\n    socket.getaddrinfo('example.invalid', 443)\n    return {'formatted': '2.23'}\n",
                encoding="utf-8",
            )
            lock_dns = keelpin.load_strict_json((d_dns / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_dns["properties"] = [lock_dns["properties"][0]]
            write_lock_with_updated_hashes(d_dns, lock_dns)
            r_dns = run_keelpin(
                "compare", "--repo", d_dns, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.8.2", "--candidate-version", "1.9.0", "--json",
            )
            self.assertEqual(r_dns.returncode, 1)
            self.assertEqual(keelpin.load_strict_json(r_dns.stdout)["matrix"][0]["reason"], "network_blocked")

            # base holds=False cleanly + candidate raises runtime exception -> changed_while_unsatisfied (P1 #6)
            d_exc = self._copy_case(tpath, "case_03_rounding_half_even", "case_base_false_cand_exc")
            fix_exc = d_exc / "keelpin_fixtures" / "check_half_up.py"
            fix_exc.write_text(
                "import ledgermath\n"
                "def observe(inputs):\n"
                "    val = str(ledgermath.quantize_amount('2.225'))\n"
                "    if val == '2.22':\n"
                "        raise RuntimeError('unexpected candidate failure')\n"
                "    return {'formatted': val}\n",
                encoding="utf-8",
            )
            lock_exc = keelpin.load_strict_json((d_exc / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_exc["properties"][0]["comparison"]["expected"] = {"formatted": "999.99"}
            write_lock_with_updated_hashes(d_exc, lock_exc)
            r_exc = run_keelpin(
                "compare", "--repo", d_exc, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.8.2", "--candidate-version", "1.8.3", "--json",
            )
            self.assertEqual(r_exc.returncode, 2)
            row_exc = keelpin.load_strict_json(r_exc.stdout)["matrix"][0]
            self.assertEqual(row_exc["status"], "modificato")
            self.assertEqual(row_exc["change_kind"], "changed_while_unsatisfied")
            self.assertEqual(row_exc["reason"], "candidate_raised_exception")

    def test_base_requirements_fail_closed_and_pep440_and_comparison_validation(self):
        # PEP 440 ~= and .* support + validation (P1 #5)
        self.assertTrue(keelpin.python_satisfies_requires((3, 14, 10), "~=3.11"))
        self.assertTrue(keelpin.python_satisfies_requires((3, 12, 4), "==3.12.*"))
        self.assertFalse(keelpin.python_satisfies_requires((3, 13, 0), "==3.12.*"))
        self.assertFalse(keelpin.python_satisfies_requires((3, 12, 4), "!=3.12.*"))
        self.assertFalse(keelpin.python_satisfies_requires((4, 0, 0), "~=3.11"))
        for bad_spec in ("python3", "~=3", ">=3.11.*", "", ">=3.11,"):
            with self.subTest(bad_spec=bad_spec), self.assertRaises(ValueError):
                keelpin.parse_python_requires_clauses(bad_spec)

        # Invalid lock rules: python_requires, comparison field restrictions, multi-kind workarounds (P1 #5, #6, P2 #10)
        base_lock = keelpin.load_strict_json((CORPUS_DIR / "case_01_yaml_bool_coercion" / "behavior.lock.json").read_text(encoding="utf-8"))
        bad_py = copy.deepcopy(base_lock)
        bad_py["environments"][0]["python_requires"] = "~=3"
        self.assertTrue(any("python_requires" in e for e in keelpin.validate_lock_data(bad_py)))

        bad_drift = copy.deepcopy(base_lock)
        bad_drift["properties"][0]["comparison"]["allow_observation_drift"] = True
        self.assertTrue(any("exact_match" in e for e in keelpin.validate_lock_data(bad_drift)))

        good_wa = copy.deepcopy(base_lock)
        good_wa["workarounds"] = [
            {
                "id": "wa-env",
                "code_ref": "consumer_app.py:10",
                "protected_properties": ["country-code-no-stays-string"],
                "selectors": {"kind": "env_vars", "with_workaround": {"W": "1"}, "without_workaround": {"W": "0"}},
            },
            {
                "id": "wa-ep",
                "code_ref": "consumer_app.py:20",
                "protected_properties": ["country-code-no-stays-string"],
                "selectors": {"kind": "entrypoints", "with_entrypoint": "observe", "without_entrypoint": "observe_raw"},
            },
            {
                "id": "wa-patch",
                "code_ref": "consumer_app.py:30",
                "protected_properties": ["country-code-no-stays-string"],
                "selectors": {
                    "kind": "patch",
                    "without_patch_path": "patches/remove_wa.diff",
                    "without_patch_sha256": "sha256:" + "a" * 64,
                },
            },
        ]
        self.assertEqual(keelpin.validate_lock_data(good_wa), [])

        # Tampered base_requirements fails closed
        with tempfile.TemporaryDirectory() as tmp:
            d_br = self._copy_case(Path(tmp), "case_10_transitive_and_base_env", "case_br_tamper")
            (d_br / "requirements-base.lock").write_text("# tampered\n", encoding="utf-8")
            r_br = run_keelpin(
                "compare", "--repo", d_br, "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE,
                "--base-version", "1.0.0", "--candidate-version", "1.0.1", "--json",
            )
            self.assertEqual(r_br.returncode, 1)
            self.assertEqual(keelpin.load_strict_json(r_br.stdout)["matrix"][0]["reason"], "base_requirements_digest_mismatch")


class GitAttributionHardeningTests(unittest.TestCase):
    def _git(self, repo: Path, *args: str) -> str:
        res = subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", *args],
            cwd=repo, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        return res.stdout.strip()

    def _commit(self, repo: Path, msg: str) -> str:
        self._git(repo, "add", "-A")
        self._git(repo, "-c", "user.name=Keelpin Test", "-c", "user.email=keelpin@example.invalid", "commit", "-qm", msg)
        return self._git(repo, "rev-parse", "HEAD")

    def test_git_bump_pr_updates_lockfile_ignores_dirty_wt_and_catches_non_target_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            repo = tpath / "consumer_git"
            shutil.copytree(CORPUS_DIR / "case_03_rounding_half_even", repo)
            # Base commit has only 1.8.2 pinned in behavior.lock.json
            lock = keelpin.load_strict_json((repo / "behavior.lock.json").read_text(encoding="utf-8"))
            lock_base = copy.deepcopy(lock)
            lock_base["pinned_versions"] = [lock["pinned_versions"][0]]
            (repo / "behavior.lock.json").write_text(json.dumps(lock_base, indent=2) + "\n", encoding="utf-8")

            self._git(repo, "init", "--quiet", "--template=")
            c_base = self._commit(repo, "Base 1.8.2")

            # Candidate commit bumps pyproject.toml AND adds 1.8.3 pin to behavior.lock.json (realistic PR!)
            pp = repo / "pyproject.toml"
            pp.write_text(pp.read_text(encoding="utf-8").replace("1.8.2", "1.8.3"), encoding="utf-8")
            (repo / "behavior.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            c_cand = self._commit(repo, "Bump ledgermath 1.8.3 + update behavior.lock.json")

            # Dirty working tree edit on BOTH behavior.lock.json and fixture must NOT affect immutable git_mode compare or verify!
            (repo / "behavior.lock.json").write_text("{corrupt working tree json", encoding="utf-8")
            (repo / "keelpin_fixtures" / "check_half_up.py").write_text("# dirty working tree\n", encoding="utf-8")

            r_clean = run_keelpin(
                "compare", "--repo", repo, "--base", c_base, "--candidate", c_cand,
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE, "--cache-dir", SUITE_CACHE_DIR, "--json",
            )
            self.assertEqual(r_clean.returncode, 2, r_clean.stderr or r_clean.stdout)
            rep = keelpin.load_strict_json(r_clean.stdout)
            self.assertTrue(rep["attribution"]["clean"])
            self.assertEqual(rep["attribution"]["lockfile_changes"], ["behavior.lock.json"])
            self.assertEqual(rep["consumer"]["lock_source"], "candidate_commit")
            self.assertEqual(rep["matrix"][0]["status"], "modificato")

            # Hole D: verify --repo in git_commit mode checks immutable Git base_snapshot even while working tree is dirty!
            rep_file = tpath / "git_report.json"
            rep_file.write_text(r_clean.stdout, encoding="utf-8")
            cand_lock_file = tpath / "cand_lock.json"
            cand_lock_file.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
            r_ver = run_keelpin("verify", "--report", rep_file, "--lock", cand_lock_file, "--repo", repo, "--find-links", WHEELHOUSE, "--json")
            self.assertEqual(r_ver.returncode, 0, r_ver.stderr or r_ver.stdout)
            self.assertTrue(keelpin.load_strict_json(r_ver.stdout)["ok"])

            # Restore clean working tree for negative attribution checks
            self._git(repo, "checkout", "--", ".")

            # False negative 1: stray subdir/requirements.txt must NOT be whitelisted
            (repo / "subdir").mkdir()
            (repo / "subdir" / "requirements.txt").write_text("other==1.0\n", encoding="utf-8")
            c_sub = self._commit(repo, "Add stray subdir/requirements.txt")
            r_sub = run_keelpin(
                "compare", "--repo", repo, "--base", c_base, "--candidate", c_sub,
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE, "--cache-dir", SUITE_CACHE_DIR, "--json",
            )
            self.assertEqual(r_sub.returncode, 1)
            rep_sub = keelpin.load_strict_json(r_sub.stdout)
            self.assertFalse(rep_sub["attribution"]["clean"])
            self.assertIn("subdir/requirements.txt", rep_sub["attribution"]["non_dependency_changes"])

            # False negative 2: non-target [tool.*] change inside pyproject.toml must fail attribution
            self._git(repo, "reset", "--hard", c_cand)
            pp.write_text(pp.read_text(encoding="utf-8") + "\n[tool.demo]\nflag = true\n", encoding="utf-8")
            c_toml = self._commit(repo, "Sneak [tool.demo] into pyproject.toml")
            r_toml = run_keelpin(
                "compare", "--repo", repo, "--base", c_base, "--candidate", c_toml,
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE, "--cache-dir", SUITE_CACHE_DIR, "--json",
            )
            self.assertEqual(r_toml.returncode, 1)
            rep_toml = keelpin.load_strict_json(r_toml.stdout)
            self.assertFalse(rep_toml["attribution"]["clean"])
            self.assertTrue(any("pyproject.toml:non_target_change:tool" in x for x in rep_toml["attribution"]["non_dependency_changes"]))

            # Weakening properties inside behavior.lock.json during bump PR must fail attribution
            self._git(repo, "reset", "--hard", c_cand)
            weak_lock = copy.deepcopy(lock)
            weak_lock["properties"][0]["comparison"]["expected"] = {"formatted": "2.22"}
            (repo / "behavior.lock.json").write_text(json.dumps(weak_lock, indent=2) + "\n", encoding="utf-8")
            c_weak = self._commit(repo, "Weaken lock expected value in bump PR")
            r_weak = run_keelpin(
                "compare", "--repo", repo, "--base", c_base, "--candidate", c_weak,
                "--lock", "behavior.lock.json", "--find-links", WHEELHOUSE, "--cache-dir", SUITE_CACHE_DIR, "--json",
            )
            self.assertEqual(r_weak.returncode, 1)
            rep_weak = keelpin.load_strict_json(r_weak.stdout)
            self.assertFalse(rep_weak["attribution"]["clean"])
            self.assertIn("behavior.lock.json:non_pin_change", rep_weak["attribution"]["non_dependency_changes"])


class AuthoringHelperAndCacheTests(unittest.TestCase):
    def test_draft_lock_refresh_hashes_version_and_cache_reuse(self):
        r_ver = run_keelpin("--version")
        self.assertEqual(r_ver.returncode, 0)
        expected_ver = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="utf-8").strip()
        self.assertIn(f"keelpin {expected_ver}", r_ver.stdout)

        # draft-lock emits valid keelpin.lock/1 to stdout without touching repo
        before = keelpin.compute_directory_tree_sha256(EXAMPLE_DIR)
        r_draft = run_keelpin(
            "draft-lock", "--repo", EXAMPLE_DIR, "--dependency", "invoice-calc",
            "--find-links", EXAMPLE_WHEELHOUSE, "--version", "1.0.0", "--version", "1.0.1",
            "--fixture", "keelpin_fixtures/check_vat_tie.py:observe",
        )
        self.assertEqual(r_draft.returncode, 0, r_draft.stderr)
        drafted = keelpin.load_strict_json(r_draft.stdout)
        self.assertEqual(keelpin.validate_lock_data(drafted), [])
        self.assertEqual(len(drafted["pinned_versions"]), 2)
        self.assertEqual(before, keelpin.compute_directory_tree_sha256(EXAMPLE_DIR))

        # refresh-hashes recomputes hashes and appends a new version to stdout
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            partial_lock = keelpin.load_strict_json((EXAMPLE_DIR / "behavior.lock.json").read_text(encoding="utf-8"))
            partial_lock["pinned_versions"] = partial_lock["pinned_versions"][:2]
            partial_lock["properties"][0]["fixture"]["sha256"] = "sha256:" + "0" * 64
            p_path = tpath / "partial.lock.json"
            p_path.write_text(json.dumps(partial_lock, indent=2) + "\n", encoding="utf-8")

            r_ref = run_keelpin(
                "refresh-hashes", "--repo", EXAMPLE_DIR, "--lock", p_path,
                "--find-links", EXAMPLE_WHEELHOUSE, "--add-version", "1.0.2",
            )
            self.assertEqual(r_ref.returncode, 0, r_ref.stderr)
            refreshed = keelpin.load_strict_json(r_ref.stdout)
            self.assertEqual(keelpin.validate_lock_data(refreshed), [])
            self.assertEqual([pv["version"] for pv in refreshed["pinned_versions"]], ["1.0.0", "1.0.1", "1.0.2"])
            self.assertEqual(
                refreshed["properties"][0]["fixture"]["sha256"],
                keelpin.sha256_file(EXAMPLE_DIR / "keelpin_fixtures" / "check_vat_tie.py"),
            )

            # Opt-in --cache-dir: first run populates (cache_used=false), second hits (cache_used=true)
            cdir = tpath / "venv_cache"
            r1 = run_keelpin(
                "compare", "--repo", EXAMPLE_DIR, "--lock", "behavior.lock.json",
                "--find-links", EXAMPLE_WHEELHOUSE, "--cache-dir", cdir,
                "--base-version", "1.0.0", "--candidate-version", "1.0.2", "--json",
            )
            r2 = run_keelpin(
                "compare", "--repo", EXAMPLE_DIR, "--lock", "behavior.lock.json",
                "--find-links", EXAMPLE_WHEELHOUSE, "--cache-dir", cdir,
                "--base-version", "1.0.0", "--candidate-version", "1.0.2", "--json",
            )
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r2.returncode, 0)
            rep1, rep2 = keelpin.load_strict_json(r1.stdout), keelpin.load_strict_json(r2.stdout)
            self.assertFalse(rep1["execution_manifest"]["cache_used"])
            self.assertTrue(rep2["execution_manifest"]["cache_used"])
            self.assertEqual(rep1["matrix"], rep2["matrix"])


class VerifierTamperTests(unittest.TestCase):
    def test_conclusive_rows_require_verified_target_and_transitive_artifacts(self):
        repo = CORPUS_DIR / "case_10_transitive_and_base_env"
        lock_path = repo / "behavior.lock.json"
        lock, lock_sha = keelpin.load_lock_file(lock_path)
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            report_path = Path(tmp) / "report.json"
            for version, status, roles in (
                ("1.0.1", "modificato", ("target",)),
                ("1.0.0", "preservato", ("target", "transitive")),
            ):
                res = run_keelpin(
                    "compare", "--repo", repo, "--lock", lock_path, "--find-links", WHEELHOUSE,
                    "--cache-dir", SUITE_CACHE_DIR, "--base-version", "1.0.0", "--candidate-version", version, "--json",
                )
                self.assertEqual(res.returncode, 2 if status == "modificato" else 0, res.stderr)
                report = json.loads(res.stdout)
                self.assertEqual(report["summary"]["overall_status"], status)
                for role in roles:
                    with self.subTest(status=status, role=role):
                        tampered = copy.deepcopy(report)
                        artifact = next(a for a in tampered["artifacts"] if a["side"] == "candidate" and a["role"] == role)
                        artifact.update(verified=False, actual_sha256=None)
                        errors = keelpin.verify_compare_report(tampered, lock, lock_sha)
                        self.assertTrue(any("unverified artifacts" in e for e in errors), errors)
                        report_path.write_text(json.dumps(tampered), encoding="utf-8")
                        verified = run_keelpin("verify", "--report", report_path, "--lock", lock_path, "--json")
                        self.assertEqual(verified.returncode, 2, verified.stdout + verified.stderr)
                        self.assertFalse(json.loads(verified.stdout)["ok"])

    def test_native_verifier_rejects_improper_promotions_and_all_four_tamper_classes(self):
        lock_path = CORPUS_DIR / "case_09_missing_fixture" / "behavior.lock.json"
        lock, lock_sha = keelpin.load_lock_file(lock_path)
        res = run_keelpin(
            "compare",
            "--repo",
            CORPUS_DIR / "case_09_missing_fixture",
            "--lock",
            "behavior.lock.json",
            "--find-links",
            WHEELHOUSE,
            "--cache-dir",
            SUITE_CACHE_DIR,
            "--base-version",
            "2.1.0",
            "--candidate-version",
            "2.2.0",
            "--json",
        )
        self.assertEqual(res.returncode, 1)
        base_report = keelpin.load_strict_json(res.stdout)
        self.assertEqual(keelpin.verify_compare_report(base_report, lock, lock_sha), [])

        # Basic authority & promotion tampering
        t1 = copy.deepcopy(base_report)
        t1["owner_decision"] = "approved"
        self.assertTrue(any("owner_decision" in e for e in keelpin.verify_compare_report(t1, lock, lock_sha)))

        t2 = copy.deepcopy(base_report)
        t2["action_authority"] = "upgrade"
        self.assertTrue(any("action_authority" in e for e in keelpin.verify_compare_report(t2, lock, lock_sha)))

        t3 = copy.deepcopy(base_report)
        t3["matrix"][1]["status"] = "preservato"
        t3["matrix"][1]["reason"] = "property_preserved"
        self.assertTrue(any("unverified fixture" in e for e in keelpin.verify_compare_report(t3, lock, lock_sha)))

        t4 = copy.deepcopy(base_report)
        t4["matrix"] = [t4["matrix"][0]]
        self.assertTrue(any("missing declared cells" in e for e in keelpin.verify_compare_report(t4, lock, lock_sha)))

        t5 = copy.deepcopy(base_report)
        t5["matrix"][0]["base"]["holds"] = False
        t5["matrix"][0]["candidate"]["holds"] = False
        self.assertTrue(any("holds==True" in e for e in keelpin.verify_compare_report(t5, lock, lock_sha)))

        # Hole A: empty artifacts[] or swapped artifact_sha256 rejected
        t_art_empty = copy.deepcopy(base_report)
        t_art_empty["artifacts"] = []
        self.assertTrue(any("artifacts must be a non-empty array" in e for e in keelpin.verify_compare_report(t_art_empty, lock, lock_sha)))

        t_art_swap = copy.deepcopy(base_report)
        t_art_swap["artifacts"][0]["filename"] = "evil-2.1.0-py3-none-any.whl"
        self.assertTrue(any("mismatch with lock" in e for e in keelpin.verify_compare_report(t_art_swap, lock, lock_sha)))

        t_mat_sha = copy.deepcopy(base_report)
        t_mat_sha["matrix"][0]["base"]["artifact_sha256"] = "sha256:" + "f" * 64
        self.assertTrue(any("artifact_sha256 does not match lockfile" in e for e in keelpin.verify_compare_report(t_mat_sha, lock, lock_sha)))

        # Hole B: preservato with differing base/candidate observed rejected; modificato with executed=False rejected
        t_obs_drift = copy.deepcopy(base_report)
        t_obs_drift["matrix"][0]["candidate"]["observed"] = {"isoformat": "2099-01-01T00:00:00+00:00", "tzinfo": "UTC"}
        errs_drift = keelpin.verify_compare_report(t_obs_drift, lock, lock_sha)
        self.assertTrue(any("base.observed == candidate.observed" in e or "exact_match" in e for e in errs_drift))

        t_mod_unexec = copy.deepcopy(base_report)
        t_mod_unexec["matrix"][0]["status"] = "modificato"
        t_mod_unexec["matrix"][0]["change_kind"] = "regression"
        t_mod_unexec["matrix"][0]["reason"] = "property_regressed"
        t_mod_unexec["matrix"][0]["candidate"]["executed"] = False
        t_mod_unexec["matrix"][0]["candidate"]["holds"] = False
        self.assertTrue(any("unless both sides executed" in e for e in keelpin.verify_compare_report(t_mod_unexec, lock, lock_sha)))

        # Hole C: incoherent completion_state AND extra unknown fields rejected
        t_comp = copy.deepcopy(base_report)
        t_comp["completion_state"] = "completed"
        self.assertTrue(any("completion_state mismatch" in e for e in keelpin.verify_compare_report(t_comp, lock, lock_sha)))

        t_extra = copy.deepcopy(base_report)
        t_extra["injected_field"] = True
        self.assertTrue(any("additionalProperties=false" in e for e in keelpin.verify_compare_report(t_extra, lock, lock_sha)))


class StandaloneExampleTests(unittest.TestCase):
    def test_python_pip_upgrade_example_end_to_end(self):
        ex_lock, _ = keelpin.load_lock_file(EXAMPLE_DIR / "behavior.lock.json")
        # Ordinary tests pass on all three versions (1.0.0, 1.0.1, 1.0.2)
        for ver in ("1.0.0", "1.0.1", "1.0.2"):
            ord_res = run_ordinary_suite_for_lock_version(
                EXAMPLE_DIR, ex_lock, ver, EXAMPLE_WHEELHOUSE, "tests/test_vat_service.py"
            )
            self.assertEqual(ord_res.returncode, 0, ord_res.stderr or ord_res.stdout)

        # Breaking bump 1.0.0 -> 1.0.1 caught (cold uncached run to keep cold path covered)
        r_break = run_keelpin(
            "compare", "--repo", EXAMPLE_DIR, "--lock", "behavior.lock.json",
            "--find-links", EXAMPLE_WHEELHOUSE, "--base-version", "1.0.0", "--candidate-version", "1.0.1", "--json",
        )
        self.assertEqual(r_break.returncode, 2)
        rep_break = keelpin.load_strict_json(r_break.stdout)
        self.assertEqual(rep_break["matrix"][0]["status"], "modificato")
        self.assertEqual(rep_break["matrix"][0]["change_kind"], "regression")
        self.assertFalse(rep_break["execution_manifest"]["cache_used"])

        # Compatible bump 1.0.0 -> 1.0.2 preserved
        r_ok = run_keelpin(
            "compare", "--repo", EXAMPLE_DIR, "--lock", "behavior.lock.json",
            "--find-links", EXAMPLE_WHEELHOUSE, "--cache-dir", SUITE_CACHE_DIR,
            "--base-version", "1.0.0", "--candidate-version", "1.0.2", "--json",
        )
        self.assertEqual(r_ok.returncode, 0)
        rep_ok = keelpin.load_strict_json(r_ok.stdout)
        self.assertEqual(rep_ok["matrix"][0]["status"], "preservato")
        self.assertIsNone(rep_ok["owner_decision"])

        # Checked-in example report verifies cleanly
        r_ver = run_keelpin(
            "verify",
            "--report",
            EXAMPLE_REPORT,
            "--lock",
            EXAMPLE_DIR / "behavior.lock.json",
            "--repo",
            EXAMPLE_DIR,
            "--find-links",
            EXAMPLE_WHEELHOUSE,
            "--json",
        )
        self.assertEqual(r_ver.returncode, 0, r_ver.stderr or r_ver.stdout)
        self.assertTrue(keelpin.load_strict_json(r_ver.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
