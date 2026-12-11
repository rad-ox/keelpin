"""Replay real PyPI wheels without network access or consumer-tree writes."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "evals" / "fixtures" / "real_pypi"
WHEELHOUSE = CORPUS / "wheelhouse"
KEELPIN = ROOT / "scripts" / "keelpin.py"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def snapshot(root):
    entries = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            entry = ("symlink", path.readlink())
        elif path.is_dir():
            entry = ("directory",)
        else:
            entry = ("file", path.read_bytes())
        entries[path.relative_to(root)] = (path.lstat().st_mode, entry)
    return entries


class RealPyPICorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix=".replay-", dir=CORPUS)
        cls.addClassCleanup(scratch.cleanup)
        cls.scratch = Path(scratch.name)
        cls.env = {
            **os.environ,
            "TMPDIR": scratch.name,
            "TEMP": scratch.name,
            "TMP": scratch.name,
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        cls.env.pop("PYTHONPATH", None)
        cls.env.pop("PYTHONHOME", None)

    def run_command(self, *args, exit_code=0, cwd=ROOT):
        result = subprocess.run(
            [str(arg) for arg in args],
            cwd=cwd,
            env=self.env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=90,
        )
        self.assertEqual(result.returncode, exit_code, result.stderr or result.stdout)
        return result

    def run_ordinary_suite(self, case_dir, name, pin):
        work = self.scratch / case_dir.name / pin["version"]
        stage = work / "consumer"
        shutil.copytree(case_dir, stage)

        requirements = work / "requirements.txt"
        pins = [(name, pin["version"], pin["artifacts"][0]["sha256"])]
        pins.extend((dep["name"], dep["version"], dep["sha256"]) for dep in pin.get("dependencies", []))
        requirements.write_text(
            "".join(f"{package}=={version} --hash={digest}\n" for package, version, digest in pins),
            encoding="utf-8",
        )
        venv = work / "venv"
        self.run_command(sys.executable, "-B", "-m", "venv", "--without-pip", venv)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        pip = [sys.executable, "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--python", python]
        self.run_command(
            *pip, "install", "--no-index", "--no-cache-dir", "--find-links", WHEELHOUSE,
            "--no-deps", "--require-hashes", "-r", requirements,
        )
        self.run_command(*pip, "check")
        result = self.run_command(python, "-B", "-m", "unittest", "discover", "-s", "tests", cwd=stage)
        self.assertRegex(result.stderr, r"Ran [1-9]\d* tests?")

    def test_real_upgrades_match_gold_without_mutating_consumers(self):
        gold = read_json(CORPUS / "gold_expected.json")["cases"]
        cases_dir = CORPUS / "cases"
        self.assertEqual(set(gold), {path.name for path in cases_dir.iterdir() if path.is_dir()})
        self.assertEqual(len(gold), 8)

        for case_id, expected in sorted(gold.items()):
            with self.subTest(case=case_id):
                case_dir = cases_dir / case_id
                before = snapshot(case_dir)
                try:
                    self.replay_case(case_dir, expected)
                finally:
                    self.assertEqual(snapshot(case_dir), before)

    def replay_case(self, case_dir, expected):
        lock_path = case_dir / "behavior.lock.json"
        lock = read_json(lock_path)
        meta = read_json(case_dir / "case_meta.json")
        manifest = tomllib.loads((case_dir / "pyproject.toml").read_text(encoding="utf-8"))
        name = lock["dependency"]["name"]
        versions = [meta["base_version"], meta["candidate_version"]]
        self.assertEqual(meta["provenance"]["kind"], "real_pypi_wheel")
        self.assertEqual(meta["dependency"], name)
        self.assertEqual(manifest["project"]["dependencies"], [f"{name}=={versions[0]}"])
        self.assertEqual([pin["version"] for pin in lock["pinned_versions"]], versions)
        for pin in lock["pinned_versions"]:
            self.run_ordinary_suite(case_dir, name, pin)

        cli = [sys.executable, "-B", KEELPIN]
        paths = ["--repo", case_dir, "--lock", lock_path.name, "--find-links", WHEELHOUSE]
        result = self.run_command(
            *cli, "compare", *paths, "--base-version", versions[0], "--candidate-version", versions[1],
            "--cache-dir", self.scratch / "cache", "--format", "json", exit_code=expected["exit_code"],
        )
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "keelpin.compare/1")
        self.assertEqual(report["completion_state"], "completed")
        self.assertEqual(report["summary"]["overall_status"], expected["status"])
        self.assertIsNone(report["owner_decision"])
        self.assertIs(report["verifier"]["checked"], True)
        self.assertIs(report["verifier"]["ok"], True)
        (row,) = report["matrix"]
        for field in ("property_id", "status", "change_kind", "reason"):
            self.assertEqual(row[field], expected[field], field)
        for side, version in zip(("base", "candidate"), versions, strict=True):
            self.assertIs(row[side]["executed"], True)
            self.assertEqual(row[side]["version"], version)
            self.assertEqual(row[side]["observed"], expected[side])

        report_path = self.scratch / case_dir.name / "report.json"
        report_path.write_text(result.stdout, encoding="utf-8")
        result = self.run_command(
            *cli, "verify", "--repo", case_dir, "--lock", lock_path,
            "--find-links", WHEELHOUSE, "--report", report_path, "--json",
        )
        verified = json.loads(result.stdout)
        self.assertIs(verified["ok"], True)
        self.assertIsNone(verified["owner_decision"])
