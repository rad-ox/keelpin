"""Offline end-to-end proofs for the npm adapter on the native Keelpin engine."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from scripts import build_node_tarballs, keelpin


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
NODE = ROOT / "evals/fixtures/node"
CORPUS = NODE / "corpus"
TARBALLS = NODE / "tarballs"
DEMO = ROOT / "examples/node-npm-upgrade"
LOCK = "behavior.lock.json"
GOLD = json.loads((NODE / "gold_expected.json").read_bytes())["cases"]
COMPAT = CORPUS / "case_02_node_compat_control"


def invoke(scratch, script, *args):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / script), *map(str, args)], cwd=ROOT, capture_output=True,
        env={**os.environ, "TMPDIR": str(scratch), "PYTHONDONTWRITEBYTECODE": "1"}, timeout=120,
    )


def cli(scratch, *args):
    return invoke(scratch, "keelpin.py", *args)


def compare(scratch, repo, links, base, candidate, *args):
    return cli(scratch, "compare", "--repo", repo, "--lock", LOCK, "--find-links", links,
               "--base-version", base, "--candidate-version", candidate, *args)


def checkout_files(repo):
    """Include byte content, directories and symlink targets; do not ignore generated files."""
    return {
        p.relative_to(repo).as_posix(): (
            ("link", os.readlink(p)) if p.is_symlink() else
            ("directory",) if p.is_dir() else ("file", hashlib.sha256(p.read_bytes()).hexdigest())
        )
        for p in repo.rglob("*")
    }


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


class NodeAdapterTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="keelpin_node_eval_", dir=ROOT)
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)

    def check_code(self, result, code=0):
        self.assertEqual(result.returncode, code, result.stderr.decode() or result.stdout.decode())

    def check_verify(self, repo, raw_report, links=TARBALLS):
        report_path = self.scratch / "verify.json"
        report_path.write_bytes(raw_report)
        result = cli(self.scratch, "verify", "--report", report_path, "--lock", repo / LOCK,
                     "--repo", repo, "--find-links", links, "--json")
        self.check_code(result)
        self.assertTrue(json.loads(result.stdout)["ok"])

    def ordinary_test(self, source, dep, version, command):
        repo = self.scratch / f"ordinary-{source.name}-{version}"
        shutil.copytree(source, repo)
        env = {
            "PATH": os.environ.get("PATH", os.defpath), "TZ": "UTC", "LC_ALL": "C.UTF-8",
            "NO_PROXY": "*", "NPM_CONFIG_OFFLINE": "true", "NPM_CONFIG_USERCONFIG": os.devnull,
            "NPM_CONFIG_GLOBALCONFIG": str(self.scratch / "empty.npmrc"),
        }
        home = self.scratch / "empty-home"
        home.mkdir(exist_ok=True)
        env["HOME"] = str(home)
        install = subprocess.run(
            ["npm", "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "--no-save",
             "--cache", str(self.scratch / "ordinary-npm-cache"), str(TARBALLS / f"{dep}-{version}.tgz")],
            cwd=repo, env=env, capture_output=True, timeout=60,
        )
        self.check_code(install)
        self.check_code(subprocess.run(command, cwd=repo, env=env, capture_output=True, timeout=30))

    def test_build_tarballs_check(self):
        self.check_code(invoke(self.scratch, "build_node_tarballs.py", "--check"))

    def test_corpus_matches_gold_while_ordinary_suites_pass(self):
        self.assertEqual({p.name for p in CORPUS.iterdir() if p.is_dir()}, GOLD.keys())
        for name, gold in GOLD.items():
            with self.subTest(case=name):
                repo = CORPUS / name
                before = checkout_files(repo)
                meta = json.loads((repo / "case_meta.json").read_bytes())
                base, candidate = [meta[key] for key in ("base_version", "candidate_version")]
                self.assertTrue(gold["ordinary_suite_must_pass_on_both"])
                for version in (base, candidate):
                    self.ordinary_test(repo, meta["dependency"], version, meta["ordinary_suite_cmd"])
                result = compare(self.scratch, repo, TARBALLS, base, candidate, "--json")
                self.check_code(result, gold["expected_exit_code"])
                report = json.loads(result.stdout)
                self.assertEqual(report["summary"]["overall_status"], gold["expected_overall_status"])
                self.assertEqual(report["completion_state"], gold["expected_completion_state"])
                self.assertEqual({
                    cell["property_id"]: {**{k: cell[k] for k in ("status", "change_kind", "reason")},
                                          "base_observed": cell["base"]["observed"],
                                          "candidate_observed": cell["candidate"]["observed"]}
                    for cell in report["matrix"]
                }, gold["expected_cells"])
                self.check_verify(repo, result.stdout)
                self.assertEqual(checkout_files(repo), before)

    def test_example_and_cached_json_markdown_replays(self):
        before = checkout_files(DEMO)
        result = compare(self.scratch, DEMO, DEMO / "tarballs", "1.0.0", "1.0.1", "--json")
        self.check_code(result, 2)
        self.assertEqual(json.loads(result.stdout)["summary"]["overall_status"], "modificato")
        result = compare(self.scratch, DEMO, DEMO / "tarballs", "1.0.0", "1.0.2", "--json")
        self.check_code(result)
        self.assertEqual(json.loads(result.stdout)["summary"]["overall_status"], "preservato")
        self.assertEqual(checkout_files(DEMO), before)

        consumer = Path(shutil.copytree(COMPAT, self.scratch / "consumer"))
        inherited = consumer / "node_modules" / "slugnorm"
        inherited.mkdir(parents=True)
        (inherited / "package.json").write_text('{"name":"slugnorm","main":"nonexistent.js"}', encoding="utf-8")
        before = checkout_files(consumer)
        cache = self.scratch / "cache"
        args = ("--repeats", "2", "--format", "both", "--cache-dir", cache)
        first = compare(self.scratch, consumer, TARBALLS, "1.2.0", "1.2.2", *args)
        self.check_code(first)
        installations = {p: p.stat().st_mtime_ns for p in cache.glob("npm_*/node_modules/slugnorm/package.json")}
        self.assertEqual(len(installations), 2)
        second = compare(self.scratch, consumer, TARBALLS, "1.2.0", "1.2.2", *args)
        self.check_code(second)
        self.assertEqual(first.stdout, second.stdout)
        self.assertIn(b'"cache_used": true', first.stdout)
        self.assertIn(b"| Execution | Node", first.stdout)
        self.assertEqual({p: p.stat().st_mtime_ns for p in installations}, installations)
        self.assertEqual(checkout_files(consumer), before)

    def test_committed_target_only_bump(self):
        repo = Path(shutil.copytree(COMPAT, self.scratch / "git-repo"))

        def git(*args):
            result = subprocess.run(
                ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "user.name=Local Test",
                 "-c", "user.email=local@example.invalid", *args], cwd=repo, capture_output=True, timeout=15,
            )
            self.check_code(result)
            return result.stdout

        git("init", "--quiet")
        git("add", ".")
        git("commit", "--quiet", "-m", "baseline")
        manifest_path = repo / "package.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["dependencies"]["slugnorm"] = "1.2.2"
        write_json(manifest_path, manifest)
        write_json(repo / "package-lock.json", {"lockfileVersion": 3})
        git("add", ".")
        git("commit", "--quiet", "-m", "target pin and native lock")
        args = ("compare", "--repo", repo, "--lock", LOCK, "--find-links", TARBALLS,
                "--base", "HEAD^", "--candidate", "HEAD", "--json")
        before = checkout_files(repo)
        clean = cli(self.scratch, *args)
        self.check_code(clean)
        report = json.loads(clean.stdout)
        self.assertEqual(report["attribution"], {
            "clean": True, "dependency_manifest_changes": ["package-lock.json", "package.json"],
            "lockfile_changes": [], "non_dependency_changes": [],
        })
        self.assertEqual(report["scope"]["candidate_version"], "1.2.2")
        self.check_verify(repo, clean.stdout)
        self.assertEqual(checkout_files(repo), before)

        manifest["dependencies"]["slugnorm"] = "1.2.1"
        manifest["dependencies"]["another-package"] = "1.0.0"
        manifest["scripts"]["unrelated"] = "echo changed"
        write_json(manifest_path, manifest)
        git("add", "package.json")
        git("commit", "--quiet", "-m", "target pin plus unrelated edits")
        before = checkout_files(repo)
        dirty = cli(self.scratch, *args)
        self.check_code(dirty, 1)
        report = json.loads(dirty.stdout)
        self.assertEqual(report["attribution"]["non_dependency_changes"],
                         ["package.json:dependencies", "package.json:scripts"])
        self.assertEqual(report["matrix"][0]["reason"], "unattributable_consumer_change")
        self.assertEqual(checkout_files(repo), before)

    def test_only_exact_package_json_pins_are_accepted(self):
        manifest = self.scratch / "package.json"
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            with self.subTest(section=section):
                write_json(manifest, {section: {"slugnorm": "1.2.0"}})
                self.assertEqual(keelpin.parse_exact_node_dependency_version(manifest, "slugnorm"), "1.2.0")
                write_json(manifest, {section: {"slugnorm": "^1.2.0"}})
                self.assertIsNone(keelpin.parse_exact_node_dependency_version(manifest, "slugnorm"))
        write_json(manifest, {"dependencies": {"slugnorm": "1.2.0"}, "optionalDependencies": {"slugnorm": "1.2.2"}})
        self.assertIsNone(keelpin.parse_exact_node_dependency_version(manifest, "slugnorm"))

    def test_network_dns_and_noncanonical_output_fail_closed(self):
        repo = Path(shutil.copytree(COMPAT, self.scratch / "guards"))
        lock_path = repo / LOCK
        lock = json.loads(lock_path.read_bytes())
        fixture = lock["properties"][0]["fixture"].copy()
        script = repo / fixture["path"]
        script.write_text("""
          import { lookup } from 'node:dns';
          import { resolve } from 'node:dns/promises';
          import { Socket } from 'node:net';
          export async function observe({ kind }) {
            if (kind === 'fetch') return fetch('http://127.0.0.1:1/');
            if (kind === 'socket') return new Socket().connect(1, '127.0.0.1');
            if (kind === 'dns') return lookup('must-not-resolve.invalid', () => {});
            if (kind === 'dns-promises') return resolve('must-not-resolve.invalid');
            if (kind === 'caught-block') {
              try { lookup('must-not-resolve.invalid', () => {}); } catch {}
              return {};
            }
            if (kind === 'nan') return { nested: [NaN] };
            if (kind === 'infinite') return Infinity;
            if (kind === 'undefined') return {a: undefined};
            await new Promise(resolve => setTimeout(resolve, 5000));
          }
        """, encoding="utf-8")
        fixture.update(sha256=keelpin.sha256_file(script), timeout_seconds=1)
        expected = {
            "fetch": "network_blocked", "socket": "network_blocked",
            "dns": "network_blocked", "dns-promises": "network_blocked", "caught-block": "network_blocked",
            "nan": "fixture_execution_error", "infinite": "fixture_execution_error",
            "undefined": "fixture_execution_error", "timeout": "fixture_timeout",
        }
        lock["properties"] = [{**lock["properties"][0], "id": kind, "fixture": fixture, "inputs": {"kind": kind}}
                              for kind in expected]
        write_json(lock_path, lock)
        result = compare(self.scratch, repo, TARBALLS, "1.2.0", "1.2.2", "--json")
        self.check_code(result, 1)
        self.assertEqual({row["property_id"]: row["reason"] for row in json.loads(result.stdout)["matrix"]}, expected)
        self.check_verify(repo, result.stdout)

    def test_node_draft_validate_refresh_and_cross_ecosystem_rejection(self):
        result = cli(self.scratch, "draft-lock", "--ecosystem", "node", "--repo", COMPAT, "--dependency", "slugnorm",
                     "--find-links", TARBALLS, "--version", "1.2.0",
                     "--node-requires=>=20,~=24.1", "--fixture", "keelpin_fixtures/check_slug.mjs:observe")
        self.check_code(result)
        original = self.scratch / "draft.json"
        original.write_bytes(result.stdout)
        draft = json.loads(result.stdout)
        self.assertEqual(draft["dependency"]["manifest"], "package.json")
        for change in ({"package_manager": "pip"}, {"environments": [{"id": "node20-any", "platform": "any",
                                                                     "python_requires": ">=3.11"}]}):
            self.assertTrue(keelpin.validate_lock_data(draft | change))
        pin = draft["pinned_versions"][0]["artifacts"][0]
        self.assertTrue(keelpin.validate_lock_data({**draft, "pinned_versions": [{
            "version": "1.2.0", "artifacts": [pin | {"filename": "slugnorm.whl"}],
        }]}))
        self.assertTrue(keelpin.node_satisfies_requires("v24.10.0", ">=20.0.0,~=24.1,==24.*"))
        self.assertFalse(keelpin.node_satisfies_requires("25.0.0", "==24.*"))
        self.assertFalse(keelpin.node_satisfies_requires("20.9.9", ">=20,~=20.10"))
        refreshed = cli(self.scratch, "refresh-hashes", "--repo", COMPAT, "--lock", original,
                        "--find-links", TARBALLS, "--add-version", "1.2.2")
        self.check_code(refreshed)
        updated = self.scratch / "updated.json"
        updated.write_bytes(refreshed.stdout)
        checked = cli(self.scratch, "validate-lock", "--lock", updated, "--repo", COMPAT,
                      "--find-links", TARBALLS, "--json")
        self.check_code(checked)
        self.assertTrue(json.loads(checked.stdout)["ok"])
        self.assertEqual([p["version"] for p in json.loads(updated.read_bytes())["pinned_versions"]], ["1.2.0", "1.2.2"])
        self.assertEqual(original.read_bytes(), result.stdout)

    def test_install_pinned_transitive_and_base_tarballs_without_scripts(self):
        repo = Path(shutil.copytree(COMPAT, self.scratch / "with-dependencies"))
        links = Path(shutil.copytree(TARBALLS, self.scratch / "links"))
        source = self.scratch / "package"
        source.mkdir()
        write_json(source / "package.json", {
            "name": "slugnorm", "version": "1.2.0", "type": "module", "main": "index.js",
            "dependencies": {"urlsign-helper": "^2.0.0"},
            "scripts": {"postinstall": "node -e \"require('node:fs').writeFileSync('postinstall-ran','yes')\""},
        })
        (source / "index.js").write_text("""
          import { existsSync } from 'node:fs';
          import { canonicalQuery } from 'urlsign-helper';
          export function observe() {
            return { query: canonicalQuery({ k: 'x y' }),
                     scriptRan: existsSync(new URL('./postinstall-ran', import.meta.url)) };
          }
        """, encoding="utf-8")
        filename, blob = build_node_tarballs.build_tarball(source)
        (links / filename).write_bytes(blob)
        (source / "index.js").write_text("export const ready = true;", encoding="utf-8")
        write_json(source / "package.json", {"name": "base-helper", "version": "1.0.0", "type": "module", "main": "index.js"})
        support, blob = build_node_tarballs.build_tarball(source)
        (links / support).write_bytes(blob)
        path = repo / LOCK
        lock = json.loads(path.read_bytes())
        env = lock["environments"][0]
        env["base_artifacts"] = [{"name": "base-helper", "version": "1.0.0", "filename": support,
                                  "sha256": keelpin.sha256_file(links / support)}]
        pin = lock["pinned_versions"][0]
        pin["artifacts"][0]["sha256"] = keelpin.sha256_file(links / filename)
        pin["dependencies"] = [{
            "name": "urlsign-helper", "version": "2.0.0", "filename": "urlsign-helper-2.0.0.tgz",
            "environment": env["id"], "sha256": keelpin.sha256_file(links / "urlsign-helper-2.0.0.tgz"),
        }]
        prop = lock["properties"][0]
        fixture = repo / prop["fixture"]["path"]
        fixture.write_text("""
          import { observe as target } from 'slugnorm';
          import { ready } from 'base-helper';
          export function observe() { return {...target(), ready}; }
        """, encoding="utf-8")
        prop["fixture"]["sha256"] = keelpin.sha256_file(fixture)
        prop["comparison"]["expected"] = {"query": "k=x+y", "scriptRan": False, "ready": True}
        write_json(path, lock)
        result = compare(self.scratch, repo, links, "1.2.0", "1.2.0", "--json")
        self.check_code(result)
        report = json.loads(result.stdout)
        self.assertEqual({r["role"] for r in report["artifacts"] if r["verified"]}, {"target", "transitive", "base_env"})
        self.check_verify(repo, result.stdout, links)
        pin.pop("dependencies")
        write_json(path, lock)
        result = compare(self.scratch, repo, links, "1.2.0", "1.2.0", "--json")
        self.check_code(result, 1)
        self.assertEqual(json.loads(result.stdout)["matrix"][0]["reason"], "env_setup_failed")

    def test_delete_check_with_node_fixture_and_native_verifier(self):
        repo = Path(shutil.copytree(COMPAT, self.scratch / "delete"))
        path = repo / LOCK
        lock = json.loads(path.read_bytes())
        prop = lock["properties"][0]
        fixture = repo / prop["fixture"]["path"]
        fixture.write_text("""
          import { articlePath } from '../consumer_app.mjs';
          export function without({ title }) { return {path: articlePath(title)}; }
          export function observe(inputs) {
            const result = without(inputs);
            return {path: result.path === '/articles/café-del-mar-' ? '/articles/café--del-mar-' : result.path};
          }
        """, encoding="utf-8")
        prop["fixture"]["sha256"] = keelpin.sha256_file(fixture)
        lock["workarounds"] = [{
            "id": "legacy-normalization", "code_ref": "consumer_app.mjs:articlePath",
            "protected_properties": [prop["id"]],
            "selectors": {"kind": "entrypoints", "with_entrypoint": "observe", "without_entrypoint": "without"},
        }]
        write_json(path, lock)
        before = checkout_files(repo)
        result = cli(self.scratch, "delete-check", "--repo", repo, "--lock", LOCK, "--find-links", TARBALLS, "--json")
        self.check_code(result)
        report = json.loads(result.stdout)
        self.assertTrue(report["summary"]["removable_on_tested_matrix"])
        self.assertEqual(report["execution_manifest"]["network_access"], "blocked_javascript_level")
        self.assertIsNone(report["owner_decision"])
        self.check_verify(repo, result.stdout)
        self.assertEqual(checkout_files(repo), before)
        result = cli(self.scratch, "delete-check", "--repo", repo, "--lock", LOCK, "--find-links", TARBALLS,
                     "--schema-version", "2", "--jobs", "4", "--repeats", "3", "--json")
        self.check_code(result)
        v2 = json.loads(result.stdout)
        self.assertEqual(v2["summary"]["overall_status"], "preservato")
        self.assertEqual(v2["execution_diagnostics"]["node_modules_copies"], len(lock["pinned_versions"]))
        self.assertEqual(v2["execution_diagnostics"]["physical_invocations"], 6 * len(lock["pinned_versions"]))
        self.check_verify(repo, result.stdout)
        if keelpin.runtime.active_edition() == "enterprise" and keelpin.runtime.probe_bwrap()["available"]:
            isolated = cli(self.scratch, "delete-check", "--repo", repo, "--lock", LOCK, "--find-links", TARBALLS,
                           "--schema-version", "2", "--sandbox", "bwrap", "--jobs", "4", "--json")
            self.check_code(isolated)
            bound = json.loads(isolated.stdout)
            self.assertEqual(bound["execution_manifest"]["network_access"], "blocked_os_network_namespace")
            self.assertEqual(bound["execution_diagnostics"]["node_modules_copies"], 0)
            self.assertEqual([r["with_value"] for r in bound["matrix"]], [r["with_value"] for r in v2["matrix"]])
        self.assertEqual(checkout_files(repo), before)
        breaking = CORPUS / "case_01_node_silent_break" / LOCK
        lock["pinned_versions"].append(json.loads(breaking.read_bytes())["pinned_versions"][1])
        write_json(path, lock)
        before = checkout_files(repo)
        result = cli(self.scratch, "delete-check", "--repo", repo, "--lock", LOCK, "--find-links", TARBALLS,
                     "--supported-version", "1.2.1", "--json")
        self.check_code(result, 2)
        report = json.loads(result.stdout)
        self.assertEqual(report["matrix"][0]["reason"], "property_regressed")
        self.assertFalse(report["summary"]["removable_on_tested_matrix"])
        self.check_verify(repo, result.stdout)
        self.assertEqual(checkout_files(repo), before)

    @unittest.skipUnless(keelpin.runtime.active_edition() == "enterprise", "requires Enterprise evidence adapter")
    def test_opt_in_evidence_cli_and_output_boundaries(self):
        repo = Path(shutil.copytree(COMPAT, self.scratch / "evidence-consumer"))
        before = checkout_files(repo)
        report = self.scratch / "report.json"
        result = compare(self.scratch, repo, TARBALLS, "1.2.0", "1.2.2", "--out", report, "--json")
        self.check_code(result)
        native = ("--repo", repo, "--report", report, "--lock", repo / LOCK)
        export = ("export-evidence", *native, "--issuer", "local-test", "--subject-id", "node-consumer",
                  "--observed-at", "2026-01-02T12:00:00Z")
        receipt = self.scratch / "receipt.json"
        self.check_code(cli(self.scratch, *export, "--out", receipt))
        body = json.loads(receipt.read_bytes())["body"]
        self.assertEqual(body["profile"], "keelpin.compat@1")
        self.assertEqual(body["result"]["ecosystem"], "node")
        self.assertEqual(body["result"]["verified_cells"], json.loads(report.read_bytes())["matrix"])
        original = receipt.read_bytes()
        self.check_code(cli(self.scratch, *export, "--out", receipt), 1)
        self.assertEqual(receipt.read_bytes(), original)
        self.check_code(cli(self.scratch, *export, "--out", receipt, "--force"))
        verify = ("verify-evidence", *native, "--receipt", receipt)
        outcome = cli(self.scratch, *verify)
        self.check_code(outcome)
        self.assertEqual(json.loads(outcome.stdout)["status"], "advisory")
        for command in (export, verify):
            denied = cli(self.scratch, *command, "--out", repo / "receipt.json", "--force")
            self.check_code(denied, 1)
            self.assertIn(b"inside --repo", denied.stderr)
        self.assertEqual(checkout_files(repo), before)


if __name__ == "__main__":
    unittest.main()
