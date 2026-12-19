# Keelpin Editions

<p align="center"><img src="assets/logo.svg" width="120" height="120" alt="Keelpin" /></p>

| Edition | Distribution | Use it to |
|---|---|---|
| **Free** | `keelpin`; [MIT open surface](LICENSE) and [Free Edition terms](LICENSE-BINARY) | Check what changed for a consumer, assess whether a workaround is still needed, and verify native reports offline. |
| **Pro** | `keelpin-pro`; proprietary, includes Free | Locate the first breaking version, find potential compatibility shims, and sweep multiple locks or dependencies across PRs. |
| **Enterprise** | `keelpin-enterprise`; proprietary, includes Pro | Evaluate untrusted PRs with Linux OS isolation and exchange independently verifiable evidence receipts. |

The standalone Free integration includes `SKILL.md`, `references/`, `schemas/`,
`examples/`, and `.github/actions/keelpin-check/action.yml`. It needs no `.drift/`
directory. Run `./install.sh` to install Free from the checkout, or use
`./install.sh --help` for offline archive installation. Evidence does not
authorize an upgrade, merge, or removal:
`owner_decision: null`.

## Command matrix

| Command or capability | Free | Pro | Enterprise | What it does |
|---|:---:|:---:|:---:|---|
| `compare --sandbox local` | Yes | Yes | Yes | Compare Python/pip or Node/npm pins; supports nested npm `install_path`, Git attribution, ABI pre-flight, `--python` / `--node`, `--fixtures-dir`, `--cache-dir`, and `--format brief\|md\|json\|both`. Use local mode only with trusted inputs. |
| `pr-check` | Yes | Yes | Yes | Native Renovate/Dependabot PR entry: resolves `pyproject.toml`/`requirements*`/`uv.lock`/`poetry.lock`/`package-lock.json` diffs, reuses job staging/cache, runs optional compound removal, and separates `preserved`, `changed`, `regression_confirmed`, and `env_unavailable` (exit 1, never green). |
| `delete-check` | Yes | Yes | Yes | Test `env_vars`, `entrypoints`, or `patch` variants; when warranted, emit a conditional certificate and unapplied removal and lock drafts for owner review. |
| `delete-check --schema-version 2` | Yes | Yes | Yes | Execute exact removal sets, optionally bound to Git refs and positive controls. Only directly verified sets get alternative drafts. |
| `draft-lock` | Yes | Yes | Yes | Draft a behavior lock, with `--auto` or `--from-native-lock` for discovery or hydration. |
| `init`, `fetch-plan`, `due` | Yes | Yes | Yes | Scaffold an oracle for owner review, identify missing artifacts, and surface lifecycle signals without applying changes. |
| `refresh-hashes` | Yes | Yes | Yes | Emit updated artifact digests without rewriting the lock. |
| `validate-lock` | Yes | Yes | Yes | Check the lock and its input bindings. |
| `verify` | Yes | Yes | Yes | Verify native reports from **all three editions** offline, without rerunning fixtures or requiring a commercial runtime. |
| `check-fixture` | Yes | Yes | Yes | Check the fixture contract before an evaluation. |
| `doctor` | Yes | Yes | Yes | Inspect local runtime capabilities. |
| `export-evidence` (unsigned advisory) | Yes | Yes | Yes | Export deterministic RFC 8785 `evidence/1` local receipts (`custody: "none"`, `advisory: true`) as `keelpin.compat@1` or `@2`, preserving exact removal sets. |
| `verify-evidence` (unsigned advisory) | Yes | Yes | Yes | Verify canonical unsigned receipts and native byte parity offline, without a DRIFT or Assertide runtime. |
| `bisect` | — | Yes | Yes | Locate a monotonic behavior transition among ordered pinned versions in $O(\log N)$ probes, or evaluate the full prefix with `--exhaustive`. |
| `scan-workarounds` | — | Yes | Yes | Discover candidate Python and JavaScript compatibility shims by static analysis. |
| `batch` | — | Yes | Yes | Sweep a bounded set of locks or dependencies across PRs and emit a unified summary with `owner_decision: null`. |
| `explore-removals`, `trace-removal`, `draft-removal`, `suggest-boundaries` | — | Yes | Yes | Explore explicit budgets or prepare diagnostics and unapplied review material; no causal claims or removal authority. |
| `--sandbox bwrap` / `--sandbox auto` | — | — | Yes | Use Linux kernel Bubblewrap network, PID, and mount namespaces for untrusted PRs. |
| `export-evidence --sign-key` / `--custody` | — | — | Yes | Detached SSHSIG signing and managed custody (`sshsig` / `fleet`) for `evidence/1` receipts. |
| `verify-evidence --signature` / `--allowed-signers` / `--require-signed` | — | — | Yes | Verify detached SSHSIG attestations, trust roots, and signed custody policies offline. |

Free builds and public exports omit both proprietary packages. Invoking a Pro
or Enterprise command or an Enterprise-only flag on Free returns `KP-E004`
with exit code `2`; Enterprise-only features are rejected the same way on Pro.
Check your active edition with `keelpin doctor --json` or `keelpin --version`.
`KEELPIN_EDITION=free|pro|enterprise` can restrict installed capabilities,
never add them. Native `verify` and Enterprise `verify-evidence` check
different artifacts; one is not a substitute for the other.
Use explicit `--sandbox bwrap` if OS isolation is required; `--sandbox auto`
can fall back to local mode, which is for trusted inputs only.

### Pro batch manifests

Use `keelpin batch --manifest batch.json --json` with an ordered `targets`
array. Each target has `repo`, `lock`, and `find_links` (one directory or a
list); `id` is optional and must be unique. Relative repository and artifact
paths are resolved from the manifest directory, and relative locks from their
consumer repository. Compare (the default) requires `base_version` and
`candidate_version`. For `"mode": "delete-check"`, optionally specify
`supported_versions` and `workarounds` arrays, otherwise all declared pins and
workarounds are evaluated. Targets may also specify `snapshot_ref` and
`fixtures_dir` (relative to the manifest directory).
Use `"schema_version": "2"` for exact removal sets with `removal_plan` or
`remove_sets` and other `/2` options. `"mode": "due"` needs only `repo` and
`lock`; its lifecycle signals do not count as behavioral preservation.

Alternatively, pass one or more `--target 'repo::lock::find_links::base::candidate'`
compare specifications relative to the working directory. Batch runs at most
four targets in parallel, retains input order, and reports `0` for all
preserved, `1` for unverified without changes, `2` for changes, or `3` for
invalid configuration. The report never grants authority.

## Complimentary Open-Source Maintainer Grant

Owners and maintainers of public repositories under an OSI-approved license
may email `rad-ox@users.noreply.github.com` with the repository URL to request a
complimentary Enterprise license for that repository. See Part III of
[LICENSE-BINARY](LICENSE-BINARY) for eligibility and terms.
