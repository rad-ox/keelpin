"""Offline native-lock and nested npm tree integration tests."""

import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

from scripts import keelpin_native_locks as locks


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def write_tgz(path, name, version, *, cjs=None, esm=None, extra_members=()):
    files = {
        "package/package.json": json.dumps({
            "name": name, "version": version,
            "exports": {"require": "./index.cjs", "import": "./index.mjs"},
            "scripts": {"postinstall": "node -e \"require('fs').writeFileSync('ran-postinstall', '')\""},
        }),
        "package/index.cjs": cjs or f"module.exports = {json.dumps(version)};\n",
        "package/index.mjs": esm or f"export default {json.dumps(version)};\n",
    }
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            root = tarfile.TarInfo("package")
            root.type = tarfile.DIRTYPE
            archive.addfile(root)
            for filename, contents in sorted(files.items()):
                payload = contents.encode()
                member = tarfile.TarInfo(filename)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))
            for member in extra_members:
                archive.addfile(member)
    return path


CLIUI_TREE = {
    "node_modules/cliui": ("cliui", "8.0.1"),
    "node_modules/ansi-regex": ("ansi-regex", "5.0.1"),
    "node_modules/ansi-styles": ("ansi-styles", "4.3.0"),
    "node_modules/color-convert": ("color-convert", "2.0.1"),
    "node_modules/color-name": ("color-name", "1.1.4"),
    "node_modules/emoji-regex": ("emoji-regex", "9.2.2"),
    "node_modules/is-fullwidth-code-point": ("is-fullwidth-code-point", "3.0.0"),
    "node_modules/string-width": ("string-width", "5.1.2"),
    "node_modules/strip-ansi": ("strip-ansi", "6.0.1"),
    "node_modules/wrap-ansi": ("wrap-ansi", "7.0.0"),
    "node_modules/wrap-ansi/node_modules/string-width": ("string-width", "4.2.3"),
    "node_modules/wrap-ansi/node_modules/strip-ansi": ("strip-ansi", "6.0.1"),
}


def cliui_tarballs(directory):
    for name, version in sorted(set(CLIUI_TREE.values())):
        kwargs = {}
        if name == "wrap-ansi":
            kwargs = {
                "cjs": "module.exports = [require('string-width'), require('strip-ansi')];",
                "esm": "import width from 'string-width'; import strip from 'strip-ansi'; export default [width, strip];",
            }
        write_tgz(directory / f"{name}-{version}.tgz", name, version, **kwargs)


class NativeLockTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="keelpin_native_eval_", dir=".")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "repo"
        self.links = self.root / "links"
        self.repo.mkdir()
        self.links.mkdir()

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def wheel(self, filename):
        path = self.links / filename
        path.write_bytes(filename.encode())
        return path

    def npm_lock(self, packages, version=3, name="package-lock.json", **extra):
        return self.write(name, json.dumps({
            "lockfileVersion": version,
            "packages": {"": {"name": "consumer", "version": "1.2.3"}, **packages},
            **extra,
        }))

    def test_discover_scoped_priority(self):
        for ecosystem, manifest, names in (
            ("python", "pkg/pyproject.toml", ("uv.lock", "requirements.lock", "requirements-lock.txt", "poetry.lock")),
            ("node", "pkg/package.json", ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml")),
        ):
            self.write(names[0], "")
            self.write(f"other/{names[0]}", "")
            self.assertIsNone(locks.discover_native_lock(self.repo, ecosystem, manifest))
            for name in reversed(names):
                expected = self.write(f"pkg/{name}", "")
                self.assertEqual(locks.discover_native_lock(self.repo, ecosystem, manifest), expected.resolve())
        with self.assertRaises(locks.NativeLockError):
            locks.discover_native_lock(self.repo, "python", "../pyproject.toml")

    def test_uv_pin_exclusion_and_compatible_wheel_hydration(self):
        first = self.wheel("disk_util-2.0-cp311-cp311-manylinux_2_17_x86_64.whl")
        preferred = self.wheel("disk_util-2.0-py3-none-any.whl")
        native = self.write("app/uv.lock", f"""
version = 1
[[package]]
name = "consumer"
version = "0.0.0"
source = {{ virtual = "." }}
[[package]]
name = "editable-project"
version = "0.0.0"
source = {{ editable = "." }}
[[package]]
name = "target-package"
version = "1.0"
[[package]]
name = "remote-only"
version = "4.0"
[[package]]
name = "disk-util"
version = "2.0"
wheels = [
    {{ url = "https://example.invalid/wheels/{first.name}", hash = "{digest(first)}" }},
    {{ filename = "{preferred.name}", hash = "{digest(preferred)}" }},
]
""")
        target = "TARGET_Package"
        self.assertEqual(locks.parse_python_native_lock(native, target), [
            {"name": "disk-util", "version": "2.0", "sha256": min(digest(first), digest(preferred))},
            {"name": "remote-only", "version": "4.0", "sha256": None},
        ])
        result = locks.hydrate_base_artifacts(
            self.repo, "python", target, [self.links], manifest_rel="app/pyproject.toml",
            wheel_compat_fn=lambda wheel: "py3-none-any" in wheel.name,
        )
        self.assertEqual(result, {
            "native_lock": "app/uv.lock",
            "base_artifacts": [{
                "name": "disk-util", "version": "2.0", "filename": preferred.name, "sha256": digest(preferred),
            }],
            "missing_from_find_links": [{"name": "remote-only", "version": "4.0"}],
            "skipped_target": [{"name": "target-package", "version": "1.0", "sha256": None}],
        })

    def test_poetry_hydration_rejects_tampered_wheel(self):
        wheel = self.wheel("some_project-1.2-py3-none-any.whl")
        native = self.write("poetry.lock", f"""
[[package]]
name = "some-project"
version = "1.2"
files = [
    {{ file = "{wheel.name}", hash = "{digest(wheel)}" }},
    {{ file = "some_project-1.2.tar.gz", hash = "sha256:{'0' * 64}" }},
]
[[package]]
name = "my.target"
version = "4.0"
""")
        good = {"name": "some-project", "version": "1.2", "sha256": digest(wheel)}
        self.assertEqual(locks.parse_python_native_lock(native, "my-target"), [good])
        self.assertEqual(locks.hydrate_base_artifacts(self.repo, "python", "my-target", [self.links])[
            "base_artifacts"], [{**good, "filename": wheel.name}])
        wheel.write_bytes(b"bad data")
        self.assertEqual(locks.hydrate_base_artifacts(self.repo, "python", "my-target", [self.links])[
            "missing_from_find_links"], [{"name": "some-project", "version": "1.2"}])

    def test_hydration_does_not_select_a_shadowed_artifact_filename(self):
        first = self.wheel("pkg-1.0-py3-none-any.whl")
        fallback = self.root / "fallback"
        fallback.mkdir()
        matching = fallback / first.name
        matching.write_bytes(b"the digest matches only this artifact")
        self.write("requirements.lock", f"pkg==1.0 --hash={digest(matching)}\n")
        result = locks.hydrate_base_artifacts(self.repo, "python", "target", [self.links, fallback])
        self.assertEqual(result["base_artifacts"], [])
        self.assertEqual(result["missing_from_find_links"], [{"name": "pkg", "version": "1.0"}])

    def test_requirements_parse_continuations_and_hydrate(self):
        wheel = self.wheel("pinned-3.0-py3-none-any.whl")
        for name in ("requirements.lock", "requirements-lock.txt", "requirements.txt"):
            with self.subTest(name=name):
                native = self.write(name, (
                    "# Generated\nZeta==1.0  # Optional copy\nMy.Target==9.0\n"
                    f"pinned[cli] == 3.0 \\\n    # next line is the hash\n    --hash={digest(wheel)}\n"
                ))
                pin = {"name": "pinned", "version": "3.0", "sha256": digest(wheel)}
                self.assertEqual(locks.parse_python_native_lock(native, "my_target"), [
                    pin, {"name": "Zeta", "version": "1.0", "sha256": None},
                ])
                result = locks.hydrate_base_artifacts(
                    self.repo, "python", "my_target", [self.links], native_lock_path=Path(name),
                )
                self.assertEqual(result["base_artifacts"], [{**pin, "filename": wheel.name}])
                self.assertEqual(result["missing_from_find_links"], [{"name": "Zeta", "version": "1.0"}])

    def test_unsafe_or_unpinned_requirements_are_rejected(self):
        for text in (
            "dep @ https://example.invalid/dep.whl", "https://example.invalid/dep.whl",
            "-e .", "--editable=./something", "-r another.txt", "dep==1.*",
        ):
            with self.subTest(text=text):
                native = self.write("requirements.lock", text)
                with self.assertRaisesRegex(locks.NativeLockError, "requirements\\.lock:1"):
                    locks.parse_python_native_lock(native, "dep")

    def test_npm_v3_nested_duplicates_and_top_level_target(self):
        integrity = "sha512-placeholder"
        native = self.npm_lock({
            path: {"version": version, **({"integrity": integrity} if name == "cliui" else {})}
            for path, (name, version) in CLIUI_TREE.items()
        })
        entries = locks.parse_npm_package_lock(native, "absent")
        self.assertEqual([e["install_path"] for e in entries], sorted(CLIUI_TREE))
        self.assertEqual([(e["name"], e["version"]) for e in entries], [CLIUI_TREE[p] for p in sorted(CLIUI_TREE)])
        self.assertEqual(next(e for e in entries if e["name"] == "cliui")["integrity"], integrity)
        for name in ("string-width", "strip-ansi"):
            self.assertEqual([
                e["install_path"] for e in locks.parse_npm_package_lock(native, name) if e["name"] == name
            ], [f"node_modules/wrap-ansi/node_modules/{name}"])

    def test_npm_v2_alias_and_v1_scoped_dependency_tree(self):
        v2 = self.npm_lock(
            {"node_modules/alias": {"name": "@scope/real", "version": "1.0.0"}},
            version=2, name="npm-shrinkwrap.json", dependencies={"not-the-v2-tree": {"version": "1.0.0"}},
        )
        self.assertEqual(locks.parse_npm_package_lock(v2, "other"), [
            {"name": "@scope/real", "version": "1.0.0", "install_path": "node_modules/alias"},
        ])
        v1 = self.write("package-lock.json", json.dumps({
            "lockfileVersion": 1, "dependencies": {
                "@scope/root": {"version": "1.0.0", "dependencies": {"thing": {"version": "2.0.0"}}},
                "thing": {"version": "3.0.0"},
            },
        }))
        self.assertEqual(locks.parse_npm_package_lock(v1, "thing"), [
            {"name": "@scope/root", "version": "1.0.0", "install_path": "node_modules/@scope/root"},
            {"name": "thing", "version": "2.0.0", "install_path": "node_modules/@scope/root/node_modules/thing"},
        ])

    def test_unsupported_pnpm_and_unsafe_paths(self):
        native = self.write("pnpm-lock.yaml", "lockfileVersion: 9.0\n")
        with self.assertRaisesRegex(locks.NativeLockError, "unsupported"):
            locks.parse_npm_package_lock(native, "target")
        for filename, content in (
            ("yarn.lock", "# yarn lockfile v1\ndotenv@^6.0.0:\n  version \"6.0.0\"\n"),
            ("bun.lock", "{ \"lockfileVersion\": 0 }\n"),
        ):
            with self.subTest(filename=filename):
                unsupported = self.write(filename, content)
                with self.assertRaisesRegex(locks.NativeLockError, rf"{re.escape(filename)} is unsupported"):
                    locks.parse_npm_package_lock(unsupported, "target")
                # Auto-discovery beside package.json distinguishes unsupported lock from missing lock.
                self.write("yarn_app/package.json", "{}")
                self.write(f"yarn_app/{filename}", content)
                with self.assertRaisesRegex(locks.NativeLockError, rf"unsupported native lock found \({re.escape(filename)}\)"):
                    locks.hydrate_base_artifacts(
                        self.repo, "node", "target", [self.links], manifest_rel="yarn_app/package.json",
                    )
                (self.repo / "yarn_app" / filename).unlink()
        self.write("pipenv_app/pyproject.toml", "[project]\nname='x'\n")
        self.write("pipenv_app/Pipfile.lock", "{}\n")
        with self.assertRaisesRegex(locks.NativeLockError, r"unsupported native lock found \(Pipfile\.lock\)"):
            locks.hydrate_base_artifacts(
                self.repo, "python", "target", [self.links], manifest_rel="pipenv_app/pyproject.toml",
            )
        for path in (
            "node_modules/../../evil", "node_modules/x/./node_modules/y", "node_modules//x",
            "node_modules/@scope", "node_modules/x/y", "node_modules/x/", "node_modules/x\\y",
            "/" + "node_modules/x", "node_modules/x/node_modules/..",
        ):
            with self.subTest(path=path):
                self.assertFalse(locks.is_safe_node_install_path(path))
                native = self.npm_lock({path: {"version": "1.0.0"}})
                with self.assertRaisesRegex(locks.NativeLockError, "install path"):
                    locks.parse_npm_package_lock(native, "target")
        self.assertTrue(locks.is_safe_node_install_path("node_modules/@scope/x/node_modules/@other/y"))

    def test_npm_hydration_preserves_paths_and_checks_tarball_metadata(self):
        cliui_tarballs(self.links)
        nested = "node_modules/wrap-ansi/node_modules/string-width"
        missing = "node_modules/wrap-ansi/node_modules/unavailable"
        tarball = self.links / "string-width-4.2.3.tgz"
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball.read_bytes()).digest()).decode("ascii")
        self.npm_lock({
            **{p: {"version": v} for p, (_, v) in CLIUI_TREE.items()},
            nested: {"version": "4.2.3", "integrity": integrity},
            missing: {"version": "1.0.0"},
        })
        write_tgz(self.links / "unavailable-1.0.0.tgz", "unrelated", "1.0.0")
        result = locks.hydrate_base_artifacts(self.repo, "node", "string-width", [self.links])
        self.assertEqual(result["native_lock"], "package-lock.json")
        self.assertEqual(len(result["base_artifacts"]), len(CLIUI_TREE) - 1)
        self.assertEqual([e for e in result["base_artifacts"] if e["name"] == "string-width"], [
            {"name": "string-width", "version": "4.2.3", "install_path": nested,
             "filename": tarball.name, "sha256": digest(tarball)},
        ])
        self.assertEqual(result["missing_from_find_links"], [
            {"name": "unavailable", "version": "1.0.0", "install_path": missing},
        ])
        self.assertEqual(result["skipped_target"], [
            {"name": "string-width", "version": "5.1.2", "install_path": "node_modules/string-width"},
        ])
        write_tgz(tarball, "string-width", "4.2.3", cjs="module.exports = 'tampered';")
        self.assertIn(
            {"name": "string-width", "version": "4.2.3", "install_path": nested},
            locks.hydrate_base_artifacts(self.repo, "node", "string-width", [self.links])["missing_from_find_links"],
        )

    @unittest.skipUnless(shutil.which("node"), "requires a real Node.js runtime")
    def test_extract_cliui_tree_and_resolve_nested_require_and_import(self):
        cliui_tarballs(self.links)
        env = self.root / "env"
        entries = []
        for install_path, (name, version) in reversed(CLIUI_TREE.items()):
            tarball = self.links / f"{name}-{version}.tgz"
            entries.append({
                "name": name, "tarball_path": tarball, "expected_sha256": digest(tarball),
                "install_path": None if install_path == f"node_modules/{name}" else install_path,
            })
        locks.extract_verified_node_tree(env, entries)
        for script_mode, code in (
            ("commonjs", """
                console.log(JSON.stringify([require('string-width'), ...require('wrap-ansi')]));
            """),
            ("module", """
                import root from 'string-width'; import wrap from 'wrap-ansi';
                console.log(JSON.stringify([root, ...wrap]));
            """),
        ):
            with self.subTest(script_mode=script_mode):
                result = subprocess.run(
                    ["node", f"--input-type={script_mode}", "--eval", code],
                    cwd=env, check=True, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(json.loads(result.stdout), ["5.1.2", "4.2.3", "6.0.1"])
        self.assertEqual(len(list(env.rglob("package.json"))), len(CLIUI_TREE))
        self.assertEqual(list(env.rglob("ran-postinstall")), [])

    def test_extractor_rejects_unsafe_paths_and_digest_mismatches(self):
        tarball = write_tgz(self.links / "dep-1.0.0.tgz", "dep", "1.0.0")
        entry = {"name": "dep", "tarball_path": tarball, "expected_sha256": digest(tarball)}
        env = self.root / "env"
        with self.assertRaisesRegex(locks.NativeLockError, "unsafe npm install_path"):
            locks.extract_verified_node_tree(env, [{**entry, "install_path": "node_modules/../../evil"}])
        with self.assertRaisesRegex(locks.NativeLockError, "SHA-256 mismatch"):
            locks.extract_verified_node_tree(env, [{**entry, "expected_sha256": "sha256:" + "0" * 64}])
        self.assertFalse(env.exists())
        env.mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        (env / "node_modules").symlink_to(Path("..") / outside.name, target_is_directory=True)
        with self.assertRaisesRegex(locks.NativeLockError, "symlink"):
            locks.extract_verified_node_tree(env, [entry])
        self.assertEqual(list(outside.iterdir()), [])

    def test_extractor_rejects_tar_traversal_and_links(self):
        link = tarfile.TarInfo("package/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        for index, member in enumerate((tarfile.TarInfo("package/../../outside"), link)):
            with self.subTest(member=member.name):
                tarball = write_tgz(self.links / "bad.tgz", "dep", "1.0.0", extra_members=[member])
                with self.assertRaisesRegex(locks.NativeLockError, "unsafe tarball member"):
                    locks.extract_verified_node_tree(self.root / f"env-{index}", [{
                        "name": "dep", "tarball_path": tarball, "expected_sha256": digest(tarball),
                    }])
        self.assertFalse((self.root / "outside").exists())

    def test_cli_help_and_inspect(self):
        command = [sys.executable, "-B", "scripts/keelpin_native_locks.py"]
        help_result = subprocess.run([*command, "--help"], check=True, capture_output=True, text=True, timeout=10)
        self.assertIn("inspect-lock", help_result.stdout)
        self.write("requirements.lock", "target==1.0\nlocal==2.0\nmissing==3.0\n")
        wheel = self.wheel("local-2.0-py3-none-any.whl")
        result = subprocess.run([
            *command, "inspect-lock", "--repo", str(self.repo), "--ecosystem", "python",
            "--dependency", "target", "--find-links", str(self.links),
        ], check=True, capture_output=True, text=True, timeout=10)
        self.assertEqual(json.loads(result.stdout), {
            "native_lock": "requirements.lock",
            "base_artifacts": [{"name": "local", "version": "2.0", "filename": wheel.name, "sha256": digest(wheel)}],
            "missing_from_find_links": [{"name": "missing", "version": "3.0"}],
            "skipped_target": [{"name": "target", "version": "1.0", "sha256": None}],
        })
