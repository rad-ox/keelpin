# Keelpin Lock and Comparison Semantics

Load this reference for comparison modes, classification, attribution, isolation, native verifier invariants, or secondary CLI routes and options.

The consumer maintainer owns the behavioral lock and both decisions.
`compare` answers “Which pinned consumer properties changed?” for the tested
versions and fixtures. `delete-check` answers “Is the workaround still needed
on the supported versions?” without removing code. Reports carry
`owner_decision: null` and `action_authority: "none"`.

## 1. Lockfile Contract (`keelpin.lock/1`)

- Unknown `schema` versions are rejected fail-closed with exit code `3`.
- Each lockfile covers **one adapter pair and one declared target dependency**: `python`/`pip` with `pyproject.toml`, or `node`/`npm` with `package.json`. `dependency.manifest` is relative to the consumer root.
- `environments[]` declares the adapter's runtime requirement and platform. Python uses numeric PEP 440-style `python_requires` and optionally `base_requirements` (hash-pinned requirements file, no URL/index directives or target collisions). Node uses numeric `node_requires` clauses such as `>=20`, `>=20.0.0`, `~=20.10`, or `==24.*`; clauses separated by commas are ANDed. These are release comparisons, not general npm ranges.
- `pinned_versions[]` lists exact versions paired with per-environment target SHA-256 digests (`artifacts[]`), plus optional `dependencies[]`. Optional environment `base_artifacts[]` are shared across both sides. All artifacts must be wheel basenames for Python and npm tarball basenames for Node; Node package versions use exact SemVer.
- `properties[]` pins stable IDs, observable names, `comparison.mode`, explicit consumer fixtures (`path` relative to consumer root, `sha256` digest, `entrypoint`, optional `timeout_seconds`), applicable environments, and deterministic `inputs`.
- `workarounds[]` may be `[]` for pure upgrade checks and supports `selectors.kind` in `env_vars | entrypoints | patch` for Slice 2 (`23 · DELETE`).

## 2. Comparison Modes

| `comparison.mode` | Allowed Lock Fields | Fixture Return Shape | `holds` Definition |
|---|---|---|---|
| `exact_match` | `mode`, `expected` (required) | Any canonical JSON value | `canonical_json(observed) == canonical_json(comparison.expected)` |
| `predicate` | `mode`, optional `allow_observation_drift` | `{"satisfied": bool, "observed": <json>, "detail"?: str}` | `raw["satisfied"]` (strict boolean) |
| `equal_observation` | `mode` only | `{"ok": bool, "observed": <json>, "detail"?: str}` | `raw["ok"]` on both sides + identical canonical `observed` |

**Fixture authoring guidance:**
- **Wire bytes vs semantic value:** `exact_match` and `equal_observation` compare the canonical JSON of whatever `observe()` returns. Return raw UTF-8/wire strings (or digests) when serialization formatting (such as JSON whitespace or key order) is part of the consumer contract; return parsed structured values when only semantic content matters.
- **Discriminating boundary inputs:** ordinary inputs often hide rounding, parsing, or normalization shifts. Prefer inputs just below, on, and just above boundary conditions (for example tie values of both parities), deriving `expected` from an explicit consumer rule — never from the candidate version's output.

## 3. 4-Quadrant Classification Truth Table

Pre-execution checks fail closed to `non verificato` (`change_kind: "none"`) before running fixtures:
`unattributable_consumer_change`, `fixture_path_invalid`, `fixture_missing`, `fixture_digest_mismatch`, `base_requirements_missing`, `base_requirements_digest_mismatch`, `version_not_pinned`, `artifact_missing`, `artifact_digest_mismatch`, `environment_incompatible`, `env_setup_failed`.

Execution guard failures also classify as `non verificato`:
`fixture_timeout`, `network_blocked`, `observation_unstable`, `fixture_execution_error`, `both_sides_failed`, `baseline_execution_error`.

When both sides return valid canonical observations:

| `base.holds` | `candidate.holds` | `base.observed == candidate.observed` | `status` | `change_kind` | `reason` |
|---|---|---|---|---|---|
| `true` | `true` | `true` | `preservato` | `none` | `property_preserved` |
| `true` | `true` | `false` (`predicate` + `allow_observation_drift: true`) | `preservato` | `none` | `property_preserved_within_predicate` |
| `true` | `true` | `false` (`equal_observation`) | `modificato` | `behavioral_shift` | `observation_changed` |
| `true` | `true` | `false` (`predicate` strict) | `modificato` | `behavioral_shift` | `observation_changed_while_predicate_held` |
| `true` | `false` | any | `modificato` | `regression` | `property_regressed` |
| `true` | uncaught runtime error in `observe()` | n/a | `modificato` | `regression` | `candidate_raised_exception` |
| `false` | `true` | any | `modificato` | `improvement` | `property_now_satisfied` |
| `false` | `false` | `true` | `non verificato` | `none` | `baseline_not_demonstrated` |
| `false` | `false` | `false` | `modificato` | `changed_while_unsatisfied` | `observation_changed_baseline_unsatisfied` |
| `false` | uncaught runtime error in `observe()` | n/a | `modificato` | `changed_while_unsatisfied` | `candidate_raised_exception` |

## 4. Attribution & Isolation Rules

- **Git bump mode (`--base` / `--candidate`):** resolves immutable commit SHAs, exports snapshots via `git archive` (`-c core.hooksPath=/dev/null -c core.autocrlf=false`) without touching the working tree, and loads repo-relative lockfiles from the immutable `candidate` commit (fallback `base`), never from a dirty working tree.
- **Exact manifest & lockfile attribution:** matches only the exact `dependency.manifest` path and native locks in its directory. Python compares TOML semantically and rejects non-target dependency or `[tool.*]` edits. Node compares JSON semantically, accepts exact target pins in `dependencies`, `devDependencies`, or `optionalDependencies`, and rejects other edits, including scripts. `package-lock.json` and `npm-shrinkwrap.json` are Node-native locks. Changes to `behavior.lock.json` appear in `lockfile_changes` only when non-pin sections are unchanged or the lock is newly introduced.
- **Same lock & fixtures on both sides:** both `base` and `candidate` execute the identical verified lockfile and immutable consumer snapshot/fixture bytes in parallel via `ThreadPoolExecutor`.
- **Python adapter:** installs verified target, transitive and base wheels via `pip --python <vpy> install --no-index --find-links ... --no-deps --require-hashes`. The fixture runs with `<vpy> -I` and a Python socket/DNS guard.
- **Node adapter (Slice 3):** installs SHA-256-verified `.tgz` files into a minimal scratch npm project via `npm install --offline --no-audit --no-fund --no-save --ignore-scripts --prefer-offline`, using an initially empty scratch npm cache and no inherited npm configuration. Provide the full installed closure as top-level pins; extra/nested installed packages and file, URL, or Git dependency references fail closed. Each `.mjs` fixture runs from a private stage containing the installed `node_modules`; ESM does not honor `NODE_PATH`. The runner blocks JavaScript network and DNS entry points and requires a plain JSON result.
- **Both adapters:** scrub inherited variables, set UTC and a deterministic locale, and enforce fixture timeouts. Opt-in `--cache-dir` is outside the consumer repo and must be trusted; keys include runtime and package-manager versions and artifact digests (plus hash-pinned base requirements for pip). These are reproducibility and accidental-egress guardrails for **trusted code**, not OS sandboxes.

## 5. Native Verifier Invariants (`keelpin verify`)

The standalone verifier fails closed (exit `2`) if any of the following fail:
1. Strict schema key parity (`additionalProperties: false` on root and all nested objects), `schema != "keelpin.compare/1"`, `owner_decision is not None`, `action_authority != "none"`, or `scope.quantifier != "tested_cases"`.
2. `consumer.lock_sha256` does not match `behavior.lock.json`, or `artifacts[]` / `matrix[].{base,candidate}.artifact_sha256` do not match the lock's pinned target, transitive, and base-env artifacts.
3. `matrix` is missing any declared `(property_id, environment)` cell, contains undeclared/duplicate cells, or is not in sorted `(property_id, environment)` order.
4. Any `preservato` cell lacks verified fixture, both sides executed, `holds == true` on both sides, `base.observed == candidate.observed` (for `property_preserved`), or `exact_match` expected equality; or any `modificato` cell has inconsistent `executed`, `holds`, `observed`, `change_kind`, and `reason`.
5. `summary.counts`, `summary.overall_status`, or `completion_state` disagree with `matrix`.
6. Optional `--repo` / `--find-links` re-hashing detects any artifact or fixture digest mismatch (in `git_commit` mode, fixtures are re-hashed from immutable `git show <base_snapshot>:<path>`, never from a dirty working tree). Python reports retain their existing `python_version` and `pip_version`; Node uses `node_version` and `npm_version`.

## 6. Workaround Checks (Slice 2)

`keelpin delete-check` compares with/without variants of each declared workaround
individually across the selected supported versions, environments and protected properties
on the same snapshot. It uses the same adapter runners and classification as
`compare`. Selectors are explicit environment variables, entrypoints, or a
digest-pinned patch applied to scratch only. Missing or non-isolable variants
are `non verificato`. Only an all-`preservato` matrix is individually removable on the tested
matrix; any removal or lock draft is conditional, with no deletion authority.

- **No cumulative drafts without joint verification:** `proposed_lock_draft` is emitted only when a single workaround is removable and no lock pinned versions or environments were excluded from the run. When multiple workarounds pass individually, or when `--supported-version`/`--environment` excludes declared lock entries, `proposed_lock_draft` is `null` and `limitations` discloses the exact exclusions and unexecuted joint removal.
- **Testing joint removal:** to verify removing multiple workarounds together, declare one combined workaround whose selector disables all members simultaneously and whose `protected_properties` is the union of their protected properties.
- **Selector-effect disclosure:** when with- and without-workaround observations never differ on any tested cell for a preserved workaround, `limitations` notes that superfluous behavior and an inert selector cannot be distinguished from that run alone.

`keelpin verify` also checks the native `keelpin.delete-check/1` report, including required derived limitations and single-workaround draft integrity.

## 7. Optional `evidence/1` Handoff

Native `compare`, `delete-check`, and `verify` need no receipt, DRIFT or Assertide.
On Enterprise and only for an explicit interop handoff, use `export-evidence` with saved report and lock bytes to emit the
canonical `{id, body}` carrier for `keelpin.compat@1`. The receipt binds native
digests, snapshot, matrix and limits; it does not re-execute fixtures or expand
the claim. Use `verify-evidence` with the original native files to check parity.

```sh
keelpin export-evidence --repo "$REPO" --report "$REPORT" --lock "$LOCK" \
  --issuer "$ISSUER" --subject-id "$SUBJECT" --observed-at "$UTC_TIME" --out "$RECEIPT"
keelpin verify-evidence --repo "$REPO" --receipt "$RECEIPT" --report "$REPORT" --lock "$LOCK"
```

`--observed-at` is caller-supplied UTC (`YYYY-MM-DDTHH:MM:SSZ`); `--out` defaults
to stdout, stays outside a supplied `--repo`, and requires `--force` to
overwrite. Unsigned receipts are `advisory`; even verified support is limited
to `tested_cases` and never authorizes action. Do not generate DRIFT artifacts,
promote an advisory receipt, or substitute receipt verification for native `verify`.

## 8. Tier S Runtime, Isolation, and Authoring Extensions

- **Nested Node `install_path` & Direct Extraction:** Node `base_artifacts[]` and `pinned_versions[].dependencies[]` accept an optional `install_path` (relative path under `node_modules/...`), enabling nested multi-version graphs (e.g., `node_modules/wrap-ansi/node_modules/string-width`). Verified `.tgz` tarballs are extracted directly via stdlib `tarfile` with `filter="data"` without running `npm install` or package lifecycle scripts.
- **Native Lock Hydration:** `draft-lock --auto` or `--from-native-lock <path>` reads `uv.lock`, `requirements.lock`, `poetry.lock`, or `package-lock.json` v2/v3 to populate `base_artifacts[]` (and nested Node `install_path` entries) offline from `--find-links`.
- **ABI Pre-flight & Custom Runtimes:** Before invoking `venv`/`pip`, Keelpin verifies PEP 425 wheel tags against the selected interpreter (`--python` / `--node`). Digest-valid wheels with incompatible ABI/platform tags fail closed immediately as `non verificato` (`artifact_abi_incompatible`).
- **Transport-Aware Runners & Linux `bwrap` OS Sandbox:** The Python runner automatically adds `src/` to `sys.path` when present and allows `AF_UNIX` / `socketpair` (for in-process `asyncio`/`anyio`/ASGI) while blocking all IP sockets and DNS calls. On Linux, `--sandbox bwrap` (or `--sandbox auto`) wraps fixture execution in `bwrap --unshare-net --unshare-pid --die-with-parent --new-session --ro-bind / /` with write access limited to disposable scratch.
- **External Fixture Overlays & UX Commands:** `--fixtures-dir <dir>` mounts verified external fixtures and delete-check patches over an immutable `--snapshot-ref HEAD` checkout without leaving untracked files in `--repo`. `scan-workarounds`, `bisect`, `doctor`, `check-fixture`, and `--format brief` (`<= 1.5 KiB`) preserve `owner_decision: null` and `action_authority: "none"`.

## 9. Secondary CLI Routes and Options

- **Authoring and verification:** `draft-lock` emits a draft with SHA-256 pins; `--auto` and `--from-native-lock "$NATIVE_LOCK"` are mutually exclusive. `refresh-hashes` recomputes digests and can add exact pins with `--add-version`, without overwriting the lock. `validate-lock` checks adapter pairing, cross-field references and supplied on-disk digests; `verify` checks native `keelpin.compare/1` or `keelpin.delete-check/1` and its lock/input bindings. Supply `--fixtures-dir "$EXT"` for pinned fixtures or patches outside the snapshot.
- **Attribution and workaround filters:** Git mode flags non-target consumer edits as `unattributable_consumer_change`. Explicit version mode runs both sides against the same staged snapshot. For `delete-check`, repeat `--supported-version "$V1"` to select a subset; omit it to check all pins. Same-failure parity (both `holds` false with identical observations) is `non verificato` (`baseline_not_demonstrated`), not `preservato`.
- **Pro:** `keelpin scan-workarounds --repo "$REPO" [--dependency "$DEP"]` finds only unverified static leads. `keelpin bisect --repo "$REPO" --lock "$LOCK" --find-links "$ARTIFACTS" --good-version "$VG" --bad-version "$VB"` searches ordered pins for `first_breaking_version` in logarithmic probes under its monotonicity assumption. Use `keelpin batch --help` for bounded evaluation of multiple locks.
- **Views and execution:** `compare` and `delete-check` support `--format md` (default), `--format json` (`--json`), `--format both`, or `--format brief` (a compact PR/agent card). Choose custom runtimes with `--python`/`--node`, repeat observations with `--repeats 2`, or opt into `--cache-dir "$CACHE"` outside `$REPO`.
- **Diagnostics and isolation:** `doctor --json` checks local Python/Node/`bwrap`/`ssh-keygen` capabilities; `check-fixture` prechecks the fixture return contract. Enterprise Linux `--sandbox bwrap` requires kernel isolation; `--sandbox auto` may fall back to trusted local execution. npm lifecycle scripts are disabled, but the JavaScript guard does not constrain subprocesses or native code.
- **Interpreting exits:** A clean `verify`/`validate-lock` or cleanly isolated `bisect` also returns `0`. For `1`, include the specific reasons (e.g. `artifact_abi_incompatible` or `env_setup_failed`). For `2` with changed behavior, distinguish `regression`, `improvement`, `behavioral_shift`, and `changed_while_unsatisfied` from invalid reports or edition denial.

