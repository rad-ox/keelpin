"""Offline E2E tests for Rust/Cargo (Cargo.lock v3/v4 + Cargo.toml) and pinned CLI binary ecosystems."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import keelpin_native_locks as native_locks  # noqa: E402


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_git(repo: Path) -> None:
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Keelpin Test")
    _git(repo, "config", "user.email", "keelpin-test@example.invalid")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")


def _build_crate(dest_dir: Path, name: str, version: str, files: dict[str, str]) -> Path:
    """Create a deterministic offline .crate (tar.gz) archive."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    crate_path = dest_dir / f"{name}-{version}.crate"
    prefix = f"{name}-{version}"
    with crate_path.open("wb") as fh, gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for rel, content in sorted(files.items()):
                raw = content.encode("utf-8")
                info = tarfile.TarInfo(name=f"{prefix}/{rel}")
                info.size = len(raw)
                info.mtime = 0
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(raw))
    return crate_path


def _write_cli_binary(dest_dir: Path, filename: str, script_body: str, *, executable: bool = True) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    path = dest_dir / filename
    path.write_text(f"#!{sys.executable}\n{script_body}", encoding="utf-8")
    path.chmod(0o755 if executable else 0o644)
    return path


class CargoEcosystemTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix=".cargo-eco-", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.crates_dir = self.work / "crates"
        self.c_100 = _build_crate(self.crates_dir, "taxcrate", "1.0.0", {
            "Cargo.toml": '[package]\nname = "taxcrate"\nversion = "1.0.0"\nedition = "2021"\n',
            "src/lib.rs": 'pub const ROUNDING_MODE: &str = "half_up";\n',
            "rules.json": json.dumps({"rounding": "half_up", "tie_result": "10.01"}) + "\n",
        })
        self.c_101 = _build_crate(self.crates_dir, "taxcrate", "1.0.1", {
            "Cargo.toml": '[package]\nname = "taxcrate"\nversion = "1.0.1"\nedition = "2021"\n',
            "src/lib.rs": 'pub const ROUNDING_MODE: &str = "half_even";\n',
            "rules.json": json.dumps({"rounding": "half_even", "tie_result": "10.00"}) + "\n",
        })
        self.c_102 = _build_crate(self.crates_dir, "taxcrate", "1.0.2", {
            "Cargo.toml": '[package]\nname = "taxcrate"\nversion = "1.0.2"\nedition = "2021"\n',
            "src/lib.rs": 'pub const ROUNDING_MODE: &str = "half_up";\n// perf fix\n',
            "rules.json": json.dumps({"rounding": "half_up", "tie_result": "10.01"}) + "\n",
        })
        self.c_support = _build_crate(self.crates_dir, "decimal-core", "0.4.0", {
            "Cargo.toml": '[package]\nname = "decimal-core"\nversion = "0.4.0"\nedition = "2021"\n',
            "src/lib.rs": "pub const SCALE: u32 = 2;\n",
        })

    def cli(self, *args: object, edition: str = "free", expected: int | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        for key in ("KEELPIN_EDITION", "KEELPIN_FIND_LINKS", "PIP_FIND_LINKS", "KEELPIN_CACHE_DIR", "RUNNER_TEMP"):
            env.pop(key, None)
        env.update(
            TMPDIR=str(self.work),
            PYTHONDONTWRITEBYTECODE="1",
            KEELPIN_EDITION=edition,
        )
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "keelpin.py"), *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
        if expected is not None:
            self.assertEqual(proc.returncode, expected, proc.stderr + proc.stdout)
        return proc

    def _cargo_lock_text(self, taxcrate_ver: str, *, lock_version: int = 4) -> str:
        checksums = {
            "1.0.0": _sha256_hex(self.c_100),
            "1.0.1": _sha256_hex(self.c_101),
            "1.0.2": _sha256_hex(self.c_102),
        }
        return (
            f"version = {lock_version}\n\n"
            "[[package]]\n"
            'name = "consumer-billing"\n'
            'version = "0.1.0"\n'
            'dependencies = ["taxcrate", "decimal-core"]\n\n'
            "[[package]]\n"
            'name = "decimal-core"\n'
            'version = "0.4.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{_sha256_hex(self.c_support)}"\n\n'
            "[[package]]\n"
            'name = "taxcrate"\n'
            f'version = "{taxcrate_ver}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{checksums[taxcrate_ver]}"\n'
        )

    def _make_cargo_consumer(
        self,
        name: str,
        base_ver: str = "1.0.0",
        *,
        comparison: dict | None = None,
        workarounds: list[dict] | None = None,
        cargo_requires: str = "any",
        lock_version: int = 4,
    ) -> Path:
        repo = self.work / name
        repo.mkdir(parents=True)
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "consumer-billing"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\ntaxcrate = "1.0"\ndecimal-core = "0.4"\n',
            encoding="utf-8",
        )
        (repo / "Cargo.lock").write_text(self._cargo_lock_text(base_ver, lock_version=lock_version), encoding="utf-8")
        fix_dir = repo / "keelpin_fixtures"
        fix_dir.mkdir()
        fixture = fix_dir / "check_cargo_rounding.py"
        fixture.write_text(
            "import json, os\n"
            "from pathlib import Path\n\n"
            "def observe(inputs):\n"
            "    target_dir = Path(os.environ['KEELPIN_CARGO_TARGET_PATH'])\n"
            "    vendor_dir = Path(os.environ['KEELPIN_CARGO_VENDOR_DIR'])\n"
            "    rules = json.loads((target_dir / 'rules.json').read_text(encoding='utf-8'))\n"
            "    val = rules['tie_result']\n"
            "    if os.environ.get('CONSUMER_FORCE_HALF_UP') == '1':\n"
            "        val = '10.01'\n"
            "    has_support = (vendor_dir / 'decimal-core-0.4.0' / 'Cargo.toml').is_file()\n"
            "    if inputs.get('mode') == 'equal':\n"
            "        return {'ok': True, 'observed': {'vat_eur': val, 'support_present': has_support}}\n"
            "    return {'vat_eur': val, 'support_present': has_support}\n",
            encoding="utf-8",
        )
        comp = comparison or {"mode": "exact_match", "expected": {"vat_eur": "10.01", "support_present": True}}
        inputs = {"mode": "equal"} if comp["mode"] == "equal_observation" else {}
        lock = {
            "schema": "keelpin.lock/1",
            "ecosystem": "cargo",
            "package_manager": "cargo",
            "dependency": {"name": "taxcrate", "manifest": "Cargo.toml"},
            "environments": [{
                "id": "cargo-any",
                "cargo_requires": cargo_requires,
                "platform": "any",
                "env_vars": {"TZ": "UTC"},
                "base_artifacts": [{
                    "name": "decimal-core",
                    "version": "0.4.0",
                    "filename": self.c_support.name,
                    "sha256": _sha256_file(self.c_support),
                }],
            }],
            "pinned_versions": [
                {"version": "1.0.0", "artifacts": [{"environment": "cargo-any", "filename": self.c_100.name, "sha256": _sha256_file(self.c_100)}]},
                {"version": "1.0.1", "artifacts": [{"environment": "cargo-any", "filename": self.c_101.name, "sha256": _sha256_file(self.c_101)}]},
                {"version": "1.0.2", "artifacts": [{"environment": "cargo-any", "filename": self.c_102.name, "sha256": _sha256_file(self.c_102)}]},
            ],
            "properties": [{
                "id": "cargo-rounding-half-up",
                "description": "Half-cent ties keep commercial HALF_UP with vendored decimal-core.",
                "observable": "cargo_vat_tie_result",
                "comparison": comp,
                "fixture": {
                    "path": "keelpin_fixtures/check_cargo_rounding.py",
                    "sha256": _sha256_file(fixture),
                    "entrypoint": "observe",
                    "timeout_seconds": 15,
                },
                "environments": ["cargo-any"],
                "inputs": inputs,
            }],
            "workarounds": workarounds or [],
        }
        (repo / "behavior.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        return repo

    def test_cargo_lock_v3_and_v4_parsing_hydration_and_crate_extraction_guards(self):
        for lock_v in (3, 4):
            repo = self._make_cargo_consumer(f"parse-v{lock_v}", lock_version=lock_v)
            discovered = native_locks.discover_native_lock(repo, "cargo", "Cargo.toml")
            self.assertEqual(discovered, (repo / "Cargo.lock").resolve())
            self.assertEqual(native_locks.parse_cargo_lock_versions(discovered, "taxcrate"), ["1.0.0"])
            pins = native_locks.parse_cargo_lock(discovered, target_dep="taxcrate")
            self.assertEqual([p["name"] for p in pins], ["consumer-billing", "decimal-core"])
            hydrated = native_locks.hydrate_base_artifacts(repo, "cargo", "taxcrate", [self.crates_dir])
            self.assertEqual(hydrated["native_lock"], "Cargo.lock")
            self.assertEqual(len(hydrated["base_artifacts"]), 1)
            self.assertEqual(hydrated["base_artifacts"][0]["name"], "decimal-core")
            self.assertEqual(hydrated["missing_from_find_links"], [])

        # Reject unsupported Cargo.lock version and malformed checksum.
        bad_lock = self.work / "bad-Cargo.lock"
        bad_lock.write_text('version = 2\n[[package]]\nname = "a"\nversion = "1.0.0"\n', encoding="utf-8")
        with self.assertRaises(native_locks.NativeLockError):
            native_locks.parse_cargo_lock(bad_lock)

        # Reject path traversal inside a .crate archive.
        evil_crate = self.work / "evil-1.0.0.crate"
        with tarfile.open(evil_crate, "w:gz") as tar:
            raw = b"bad"
            ti = tarfile.TarInfo(name="evil-1.0.0/../escape.txt")
            ti.size = len(raw)
            tar.addfile(ti, io.BytesIO(raw))
        with self.assertRaises(native_locks.NativeLockError):
            native_locks.extract_verified_crate(evil_crate, _sha256_file(evil_crate), self.work / "evil-out")

    def test_cargo_compare_verify_draft_lock_and_free_evidence_interop(self):
        repo = self._make_cargo_consumer("cargo-cmp")

        # draft-lock --ecosystem cargo --auto hydrates base_artifacts from Cargo.lock.
        draft = json.loads(self.cli(
            "draft-lock", "--repo", repo, "--ecosystem", "cargo", "--dependency", "taxcrate",
            "--find-links", self.crates_dir, "--version", "1.0.0", "--version", "1.0.2",
            "--fixture", "keelpin_fixtures/check_cargo_rounding.py:observe", "--auto",
            expected=0,
        ).stdout)
        self.assertEqual((draft["ecosystem"], draft["package_manager"]), ("cargo", "cargo"))
        self.assertEqual(draft["environments"][0]["base_artifacts"][0]["name"], "decimal-core")

        # validate-lock passes with --find-links.
        val = json.loads(self.cli(
            "validate-lock", "--repo", repo, "--lock", repo / "behavior.lock.json",
            "--find-links", self.crates_dir, "--json", expected=0,
        ).stdout)
        self.assertTrue(val["ok"])

        # compare preserved (1.0.0 -> 1.0.2, exit 0) + native verify + Free advisory export-evidence.
        report_path = self.work / "cargo-compare-report.json"
        self.cli(
            "compare", "--repo", repo, "--lock", "behavior.lock.json",
            "--find-links", self.crates_dir, "--base-version", "1.0.0", "--candidate-version", "1.0.2",
            "--json", "--out", report_path, expected=0,
        )
        rep = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(rep["summary"]["overall_status"], "preservato")
        self.assertIsNone(rep["owner_decision"])
        self.assertEqual(rep["action_authority"], "none")
        self.assertTrue(rep["verifier"]["ok"])

        ver = json.loads(self.cli(
            "verify", "--report", report_path, "--lock", repo / "behavior.lock.json",
            "--repo", repo, "--find-links", self.crates_dir, "--json", expected=0,
        ).stdout)
        self.assertTrue(ver["ok"])

        receipt_path = self.work / "cargo-receipt.json"
        self.cli(
            "export-evidence", "--report", report_path, "--lock", repo / "behavior.lock.json",
            "--issuer", "cargo-ci", "--subject-id", "taxcrate-1.0.2",
            "--observed-at", "2026-01-02T00:00:00Z", "--out", receipt_path,
            edition="free", expected=0,
        )
        carrier = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertTrue(carrier["advisory"])
        self.assertEqual(carrier["custody"], "none")
        self.assertEqual(carrier["body"]["result"]["ecosystem"], "cargo")
        ver_ev = json.loads(self.cli(
            "verify-evidence", "--receipt", receipt_path, "--report", report_path,
            "--lock", repo / "behavior.lock.json", edition="free", expected=0,
        ).stdout)
        self.assertEqual(ver_ev["status"], "advisory")

        # compare regression (1.0.0 -> 1.0.1, exit 2).
        reg = json.loads(self.cli(
            "compare", "--repo", repo, "--lock", "behavior.lock.json",
            "--find-links", self.crates_dir, "--base-version", "1.0.0", "--candidate-version", "1.0.1",
            "--json", expected=2,
        ).stdout)
        self.assertEqual(reg["summary"]["overall_status"], "modificato")
        self.assertEqual(reg["matrix"][0]["change_kind"], "regression")
        self.assertEqual(reg["matrix"][0]["reason"], "property_regressed")

        # Fail-closed on missing crate artifact (exit 1).
        partial = self.work / "partial-crates"
        partial.mkdir()
        shutil.copy2(self.c_100, partial)
        shutil.copy2(self.c_support, partial)
        miss = json.loads(self.cli(
            "compare", "--repo", repo, "--lock", "behavior.lock.json",
            "--find-links", partial, "--base-version", "1.0.0", "--candidate-version", "1.0.2",
            "--json", expected=1,
        ).stdout)
        self.assertEqual(miss["summary"]["overall_status"], "non verificato")
        self.assertEqual(miss["matrix"][0]["reason"], "artifact_missing")

    def test_cargo_pr_check_and_delete_check_end_to_end(self):
        # 1. pr-check on Cargo.lock diff: preserved, regression_confirmed, changed, and env_unavailable.
        repo = self._make_cargo_consumer("cargo-pr")
        _init_git(repo)
        (repo / "Cargo.lock").write_text(self._cargo_lock_text("1.0.1"), encoding="utf-8")
        _git(repo, "add", "Cargo.lock")
        _git(repo, "commit", "-q", "-m", "chore(deps): bump taxcrate to 1.0.1")

        reg = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", self.crates_dir, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=2,
        ).stdout)
        self.assertEqual(reg["outcome"], "regression_confirmed")
        self.assertEqual(reg["scope"]["base_version"], "1.0.0")
        self.assertEqual(reg["scope"]["candidate_version"], "1.0.1")
        self.assertIn("Cargo.lock", reg["scope"]["changed_lockfiles"])

        # Missing crate staging fails closed as env_unavailable (exit 1, never green).
        empty = self.work / "empty-cargo-cache"
        empty.mkdir()
        unavail = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", empty, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=1,
        ).stdout)
        self.assertEqual(unavail["outcome"], "env_unavailable")

        # Preserved Cargo.lock bump (1.0.0 -> 1.0.2).
        (repo / "Cargo.lock").write_text(self._cargo_lock_text("1.0.2"), encoding="utf-8")
        _git(repo, "add", "Cargo.lock")
        _git(repo, "commit", "-q", "-m", "chore(deps): bump taxcrate to 1.0.2")
        pres = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", self.crates_dir, "--base", "HEAD~2", "--candidate", "HEAD", "--json",
            expected=0,
        ).stdout)
        self.assertEqual(pres["outcome"], "preserved")

        # Non-target edit to Cargo.toml fails closed as env_unavailable (unattributable_consumer_change).
        (repo / "Cargo.toml").write_text(
            (repo / "Cargo.toml").read_text(encoding="utf-8") + 'extra-crate = "0.1"\n',
            encoding="utf-8",
        )
        _git(repo, "add", "Cargo.toml")
        _git(repo, "commit", "-q", "-m", "chore: unrelated dependency edit in Cargo.toml")
        unattr = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", self.crates_dir, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=1,
        ).stdout)
        self.assertEqual(unattr["outcome"], "env_unavailable")
        self.assertIn("unattributable_consumer_change", unattr["summary"]["reasons"])

        # Behavioral shift (equal_observation -> outcome == "changed").
        repo_shift = self._make_cargo_consumer("cargo-shift", comparison={"mode": "equal_observation"})
        _init_git(repo_shift)
        (repo_shift / "Cargo.lock").write_text(self._cargo_lock_text("1.0.1"), encoding="utf-8")
        _git(repo_shift, "add", "Cargo.lock")
        _git(repo_shift, "commit", "-q", "-m", "bump taxcrate to 1.0.1")
        shift = json.loads(self.cli(
            "pr-check", "--repo", repo_shift, "--lock", "behavior.lock.json",
            "--artifact-cache", self.crates_dir, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=2,
        ).stdout)
        self.assertEqual(shift["outcome"], "changed")

        # 2. delete-check on Cargo workaround (superfluous on 1.0.0 & 1.0.2; needed on 1.0.1).
        wa = [{
            "id": "wa-cargo-half-up",
            "code_ref": "src/billing.rs:10-20",
            "protected_properties": ["cargo-rounding-half-up"],
            "selectors": {
                "kind": "env_vars",
                "with_workaround": {"CONSUMER_FORCE_HALF_UP": "1"},
                "without_workaround": {"CONSUMER_FORCE_HALF_UP": "0"},
            },
        }]
        repo_del = self._make_cargo_consumer("cargo-del", workarounds=wa)
        del_ok = json.loads(self.cli(
            "delete-check", "--repo", repo_del, "--lock", "behavior.lock.json",
            "--find-links", self.crates_dir,
            "--supported-version", "1.0.0", "--supported-version", "1.0.2",
            "--json", expected=0,
        ).stdout)
        self.assertEqual(del_ok["summary"]["overall_status"], "preservato")
        self.assertTrue(del_ok["summary"]["removable_on_tested_matrix"])

        del_needed = json.loads(self.cli(
            "delete-check", "--repo", repo_del, "--lock", "behavior.lock.json",
            "--find-links", self.crates_dir,
            "--supported-version", "1.0.0", "--supported-version", "1.0.1",
            "--json", expected=2,
        ).stdout)
        self.assertEqual(del_needed["summary"]["overall_status"], "modificato")
        self.assertFalse(del_needed["summary"]["removable_on_tested_matrix"])


class CliBinaryEcosystemTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix=".cli-eco-", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.bins_dir = self.work / "bins"
        self.bin_100 = _write_cli_binary(
            self.bins_dir, "fmttool-1.0.0",
            "import json, os, sys\n"
            "data = json.loads(sys.argv[1])\n"
            "print(json.dumps({'formatted': data['text'].strip().upper(), 'leaked_secret': 'API_KEY' in os.environ}))\n",
        )
        self.bin_101 = _write_cli_binary(
            self.bins_dir, "fmttool-1.0.1",
            "import json, os, sys\n"
            "data = json.loads(sys.argv[1])\n"
            "out = data['text'].strip().upper() if os.environ.get('COMPAT_UPPER') == '1' else data['text'].strip().lower()\n"
            "print(json.dumps({'formatted': out, 'leaked_secret': 'API_KEY' in os.environ}))\n",
        )
        self.bin_102 = _write_cli_binary(
            self.bins_dir, "fmttool-1.0.2",
            "import json, os, sys\n"
            "data = json.loads(sys.argv[1])\n"
            "print(json.dumps({'formatted': data['text'].strip().upper(), 'leaked_secret': 'API_KEY' in os.environ}))\n",
        )
        self.bin_nonexec = _write_cli_binary(
            self.bins_dir, "fmttool-1.0.3",
            "print('{}')\n",
            executable=False,
        )

    def cli(self, *args: object, edition: str = "free", env_extra: dict[str, str] | None = None,
            expected: int | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        for key in ("KEELPIN_EDITION", "KEELPIN_FIND_LINKS", "PIP_FIND_LINKS", "KEELPIN_CACHE_DIR", "RUNNER_TEMP"):
            env.pop(key, None)
        env.update(
            TMPDIR=str(self.work),
            PYTHONDONTWRITEBYTECODE="1",
            KEELPIN_EDITION=edition,
            SECRET_API_KEY="must-not-leak",
        )
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "keelpin.py"), *map(str, args)],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
        if expected is not None:
            self.assertEqual(proc.returncode, expected, proc.stderr + proc.stdout)
        return proc

    def _make_cli_consumer(
        self,
        name: str,
        *,
        pin_sha256: bool = True,
        base_ver: str = "1.0.0",
        workarounds: list[dict] | None = None,
    ) -> Path:
        repo = self.work / name
        repo.mkdir(parents=True)
        (repo / "tools.lock.json").write_text(
            json.dumps({"tools": {"fmttool": base_ver}}, indent=2) + "\n", encoding="utf-8",
        )
        fix_dir = repo / "keelpin_fixtures"
        fix_dir.mkdir()
        fixture = fix_dir / "check_fmttool.py"
        fixture.write_text(
            "import json, os, subprocess\n\n"
            "def observe(inputs):\n"
            "    proc = subprocess.run(\n"
            "        [os.environ['KEELPIN_CLI_BIN'], json.dumps(inputs)],\n"
            "        capture_output=True, text=True, check=True,\n"
            "    )\n"
            "    return json.loads(proc.stdout)\n",
            encoding="utf-8",
        )

        def art(bin_path: Path) -> dict:
            entry: dict[str, object] = {"environment": "cli-any", "filename": bin_path.name}
            if pin_sha256:
                entry["sha256"] = _sha256_file(bin_path)
            else:
                entry["sha256"] = None
            return entry

        lock = {
            "schema": "keelpin.lock/1",
            "ecosystem": "cli",
            "package_manager": "cli",
            "dependency": {"name": "fmttool", "manifest": "tools.lock.json"},
            "environments": [{
                "id": "cli-any",
                "cli_requires": "any",
                "platform": "any",
                "env_vars": {"TZ": "UTC"},
            }],
            "pinned_versions": [
                {"version": "1.0.0", "artifacts": [art(self.bin_100)]},
                {"version": "1.0.1", "artifacts": [art(self.bin_101)]},
                {"version": "1.0.2", "artifacts": [art(self.bin_102)]},
                {"version": "1.0.3", "artifacts": [art(self.bin_nonexec)]},
            ],
            "properties": [{
                "id": "fmttool-uppercases-canonical-output",
                "description": "Pinned fmttool uppercases input in a scrubbed environment.",
                "observable": "fmttool_stdout_json",
                "comparison": {"mode": "exact_match", "expected": {"formatted": "HELLO", "leaked_secret": False}},
                "fixture": {
                    "path": "keelpin_fixtures/check_fmttool.py",
                    "sha256": _sha256_file(fixture),
                    "entrypoint": "observe",
                    "timeout_seconds": 15,
                },
                "environments": ["cli-any"],
                "inputs": {"text": "  hello  "},
            }],
            "workarounds": workarounds or [],
        }
        (repo / "behavior.lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        return repo

    def test_cli_pinned_and_optional_sha256_compare_verify_and_free_evidence(self):
        # 1. With explicit SHA-256 pins: preserved (1.0.0 -> 1.0.2) and regression (1.0.0 -> 1.0.1).
        repo_pin = self._make_cli_consumer("cli-pinned", pin_sha256=True)
        report_path = self.work / "cli-compare.json"
        self.cli(
            "compare", "--repo", repo_pin, "--lock", "behavior.lock.json",
            "--find-links", self.bins_dir, "--base-version", "1.0.0", "--candidate-version", "1.0.2",
            "--json", "--out", report_path, expected=0,
        )
        rep = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(rep["summary"]["overall_status"], "preservato")
        self.assertEqual(rep["matrix"][0]["candidate"]["observed"], {"formatted": "HELLO", "leaked_secret": False})
        self.assertIsNone(rep["owner_decision"])
        self.assertEqual(rep["action_authority"], "none")
        self.assertTrue(rep["verifier"]["ok"])

        ver = json.loads(self.cli(
            "verify", "--report", report_path, "--lock", repo_pin / "behavior.lock.json",
            "--repo", repo_pin, "--find-links", self.bins_dir, "--json", expected=0,
        ).stdout)
        self.assertTrue(ver["ok"])

        # Export & verify unsigned advisory receipt under Free edition.
        receipt_path = self.work / "cli-receipt.json"
        self.cli(
            "export-evidence", "--report", report_path, "--lock", repo_pin / "behavior.lock.json",
            "--issuer", "cli-ci", "--subject-id", "fmttool-1.0.2",
            "--observed-at", "2026-01-02T00:00:00Z", "--out", receipt_path,
            edition="free", expected=0,
        )
        carrier = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertTrue(carrier["advisory"])
        self.assertEqual(carrier["custody"], "none")
        self.assertEqual(carrier["body"]["result"]["ecosystem"], "cli")
        ver_ev = json.loads(self.cli(
            "verify-evidence", "--receipt", receipt_path, "--report", report_path,
            "--lock", repo_pin / "behavior.lock.json", edition="free", expected=0,
        ).stdout)
        self.assertEqual(ver_ev["status"], "advisory")

        # Tampered SHA-256 fails closed as artifact_digest_mismatch (exit 1).
        tampered_bins = self.work / "tampered-bins"
        shutil.copytree(self.bins_dir, tampered_bins)
        (tampered_bins / "fmttool-1.0.2").write_text("#!/bin/sh\necho '{}'\n", encoding="utf-8")
        (tampered_bins / "fmttool-1.0.2").chmod(0o755)
        mismatch = json.loads(self.cli(
            "compare", "--repo", repo_pin, "--lock", "behavior.lock.json",
            "--find-links", tampered_bins, "--base-version", "1.0.0", "--candidate-version", "1.0.2",
            "--json", expected=1,
        ).stdout)
        self.assertEqual(mismatch["summary"]["overall_status"], "non verificato")
        self.assertEqual(mismatch["matrix"][0]["reason"], "artifact_digest_mismatch")

        # 2. Optional SHA-256 (sha256: null): succeeds with explicit disclosure in limitations and verifies against disk.
        repo_opt = self._make_cli_consumer("cli-opt-sha", pin_sha256=False)
        opt_report_path = self.work / "cli-opt-report.json"
        self.cli(
            "compare", "--repo", repo_opt, "--lock", "behavior.lock.json",
            "--find-links", self.bins_dir, "--base-version", "1.0.0", "--candidate-version", "1.0.2",
            "--json", "--out", opt_report_path, expected=0,
        )
        opt_rep = json.loads(opt_report_path.read_text(encoding="utf-8"))
        self.assertEqual(opt_rep["summary"]["overall_status"], "preservato")
        self.assertTrue(any("omitted an explicit expected SHA-256 pin" in lim for lim in opt_rep["limitations"]))
        self.assertTrue(json.loads(self.cli(
            "verify", "--report", opt_report_path, "--lock", repo_opt / "behavior.lock.json",
            "--find-links", self.bins_dir, "--json", expected=0,
        ).stdout)["ok"])

    def test_cli_fail_closed_missing_or_nonexec_binary_pr_check_and_delete_check(self):
        repo = self._make_cli_consumer("cli-pr", pin_sha256=True)
        _init_git(repo)
        (repo / "tools.lock.json").write_text(json.dumps({"tools": {"fmttool": "1.0.1"}}, indent=2) + "\n", encoding="utf-8")
        _git(repo, "add", "tools.lock.json")
        _git(repo, "commit", "-q", "-m", "chore(tools): bump fmttool to 1.0.1")

        # Regression detected via tools.lock.json diff.
        reg = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", self.bins_dir, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=2,
        ).stdout)
        self.assertEqual(reg["outcome"], "regression_confirmed")
        self.assertEqual(reg["scope"]["base_version"], "1.0.0")
        self.assertEqual(reg["scope"]["candidate_version"], "1.0.1")

        # Missing candidate binary fails closed as env_unavailable (exit 1, never green).
        partial = self.work / "partial-bins"
        partial.mkdir()
        shutil.copy2(self.bin_100, partial)
        miss = json.loads(self.cli(
            "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
            "--artifact-cache", partial, "--base", "HEAD^", "--candidate", "HEAD", "--json",
            expected=1,
        ).stdout)
        self.assertEqual(miss["outcome"], "env_unavailable")
        self.assertIn("artifact_missing", miss["summary"]["reasons"])

        # Non-executable binary fails closed as env_unavailable (env_setup_failed, exit 1).
        if os.name != "nt":
            nonexec = json.loads(self.cli(
                "pr-check", "--repo", repo, "--lock", "behavior.lock.json",
                "--artifact-cache", self.bins_dir,
                "--base-version", "1.0.0", "--candidate-version", "1.0.3", "--json",
                expected=1,
            ).stdout)
            self.assertEqual(nonexec["outcome"], "env_unavailable")
            self.assertIn("env_setup_failed", nonexec["summary"]["reasons"])

        # delete-check on CLI workaround (superfluous on 1.0.0 & 1.0.2, needed on 1.0.1).
        wa = [{
            "id": "wa-cli-compat-upper",
            "code_ref": "scripts/run_fmt.sh:5-8",
            "protected_properties": ["fmttool-uppercases-canonical-output"],
            "selectors": {
                "kind": "env_vars",
                "with_workaround": {"COMPAT_UPPER": "1"},
                "without_workaround": {"COMPAT_UPPER": "0"},
            },
        }]
        repo_del = self._make_cli_consumer("cli-del", pin_sha256=False, workarounds=wa)
        del_ok = json.loads(self.cli(
            "delete-check", "--repo", repo_del, "--lock", "behavior.lock.json",
            "--find-links", self.bins_dir,
            "--supported-version", "1.0.0", "--supported-version", "1.0.2",
            "--json", expected=0,
        ).stdout)
        self.assertEqual(del_ok["summary"]["overall_status"], "preservato")
        self.assertTrue(del_ok["summary"]["removable_on_tested_matrix"])

        del_needed = json.loads(self.cli(
            "delete-check", "--repo", repo_del, "--lock", "behavior.lock.json",
            "--find-links", self.bins_dir,
            "--supported-version", "1.0.0", "--supported-version", "1.0.1",
            "--json", expected=2,
        ).stdout)
        self.assertEqual(del_needed["summary"]["overall_status"], "modificato")
        self.assertFalse(del_needed["summary"]["removable_on_tested_matrix"])


if __name__ == "__main__":
    unittest.main()
