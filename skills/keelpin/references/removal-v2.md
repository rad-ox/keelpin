# Exact removal experiments (`delete-check/2`)

Opt in with `delete-check --schema-version 2`. The default remains `/1`. Both
use `keelpin.lock/1`; `/2` adds `keelpin.removal-plan/1` and never implies an
upgrade or deletion mandate. All results are bounded by `tested_cases`.

```sh
keelpin delete-check --schema-version 2 --repo "$REPO" \
  --lock behavior.lock.json --find-links "$ARTIFACTS" \
  --remove-set a --remove-set b --remove-set a,b --jobs 4 --format brief
```

Only a directly executed set can support its exact removal. Without explicit
sets, the CLI checks the selected singletons and the whole selected group.
If at least one singleton regresses and at least two preserve behavior on
all their requested cells, it also checks those preserving singletons as
one exact group. This follow-up does not run with an explicit plan, explicit
sets, Git removal variants, or `--fail-fast`.
Each eligible set has its own draft against the **original** lock. Treat
drafts as alternatives; never combine them. An observed regression wins over
incompleteness. `overall_status` describes behavior; `check_status` also
requires policy coverage and any requested activation. Exit codes: `0`
preserved, `1` unverified, `2` modified or tier denial, `3` invalid usage.

## Plan, selectors and witness

The JSON input to `--removal-plan` has `schema: "keelpin.removal-plan/1"` and
`removal_sets`: a list of objects with `members` and optional `label` and
`composition`. The canonical request, plan digest, and external source digest
when applicable are included in the report. CLI scope and control switches
cannot override an explicit plan.

| Optional plan field | Meaning |
| --- | --- |
| `versions`, `environments` | Exact requested coordinates; omitted selects the declared policy. |
| `support_versions` | Finite support policy; defaults to all lock pins. Use an explicit policy to place a historical control outside support. |
| `property_scope` | `protected_properties` or `all_locked_properties`. |
| `declared_support_spec` | `{syntax, expression, interpretation: "declared_only"}`; not an enumeration of a range. |
| `selectors` | By workaround ID, `with`/`without` maps using `{"op":"set","value":"..."}`, `{"op":"unset"}`, or `{"op":"keep"}`. |
| `composition.patches` (on a set) | Ordered array of `{path, sha256}` for an explicit recipe. Automatic composition is limited to disjoint files. |
| `composition.property_entrypoints` (on a set) | By property ID, `{with, without}` entrypoint names on the pinned fixture. |
| `control_versions` | Pinned historical versions expecting `with` to hold and `without` to regress. Their observations never change support coverage. |
| `sentinels` | Per property `{property_id, entrypoint, expected_with, expected_without}`. A separate process and entrypoint witness consumer-resolved state, not just the input flag. |
| `activation_requirement` | `observe` or `require_witness_on_supported_or_control`. |

Use `--control-version` and `--require-activation` without a plan. Controls
never remove a pin from the support policy. Missing or ineffective controls
do not establish activation; a joint witness is scoped to the group.

`--snapshot-ref OLD --without-ref label=NEW` needs a lock in the older
commit. Both refs are resolved to immutable commits. The old commit must
precede the new one and pin unchanged fixture, manifest and native-lock
bytes. The experiment covers the **entire** allowed diff, not just a
workaround. Git-ref variants are not draft-lock suggestions.

## Verification, authoring and CI

`verify --report REPORT --lock LOCK` checks structure without replaying
fixtures. `--repo` rebuilds materialized variants; `--find-links` binds
artifact bytes; `--plan` verifies the original bytes of an external plan.
Unknown versions fail closed. Native verification does not authenticate
who ran the experiment. Language-level guards are not OS sandboxes.

- `init --repo REPO --dependency NAME --find-links DIR --auto` composes a
  scaffold and draft; an undeclared oracle never produces an executable
  `lock/1`. Supply `--fixture` and `--expected-json` for an exact oracle.
- `fetch-plan --repo REPO --find-links DIR --from-native-lock uv.lock` emits
  missing pins/hashes or npm SRI. It does not execute acquisition commands.
  `refresh-hashes --add-version VERSION --from-native-lock LOCK` anchors the
  new target to the native lock before adding its SHA-256.
- `due --repo REPO` reports exact pins below a supported manifest floor.
  An unclassified range or a moved floor is not removal evidence.
- The Action supports `/1` and `/2`, and separates check status, behavior
  status, completion, coverage and report digest. Large payloads set
  `report-json-omitted` instead of publishing truncated JSON. Use a read-only
  `pull_request` workflow with trusted fixtures and preloaded local assets.
- `--fail-fast` keeps the full requested relation and marks unrun cells
  `skipped_fail_fast`. Parallel scheduling and diagnostics do not enter the
  evidence-core digest. Repeats are never deduplicated against each other.

The [removal plan schema](../schemas/keelpin-removal-plan.schema.json) and
[native report schema](../schemas/keelpin-delete-v2.schema.json) describe JSON
shape. Use native `verify` for coordinate, digest, and artifact invariants.

Enterprise exports `delete-check/2` **only** as `keelpin.compat@2`; `compare/1`
and `delete-check/1` remain `@1`. When the report came from an external plan,
pass `--plan` to export, verify and ingest the original bytes. Assertide treats
the exact removal set as part of the obligation and cannot combine receipts
for `{a}` and `{b}` into a receipt for `{a,b}`. Signature and artifact parity
are not replay or operational authority.

For `/2` targets, batch exposes both `plan_digest` (the native plan digest,
including labels) and `plan_identity` (the semantic identity used by
`compat@2`).

## Pro diagnostics

`explore-removals --algorithm ddmin|frontier --budget N --remove-set a,b`
uses the explicitly selected `--version`, `--environment` and `--property`.
`one_minimal` means checked one-member neighbors pass for the same failure
signature. An incomplete, unresolved, or budget-limited frontier only covers
exact observed sets and makes no monotonicity assumption.

`trace-removal` reexecutes one exact coordinate separately with
`--code-ref file:start-end`. Python reports import and observe lines with
`sys.monitoring` (3.12+) or `sys.settrace` (3.11); Node reports bounded V8
ranges, not Python-equivalent line evidence. `--region-sha256` binds a
baseline source region. Neither a trace difference nor a witnessed removal
of an executed region satisfies an activation requirement.

`draft-removal --code-ref file:start-end` (or `--scan-report` with a
`--candidate-id`) emits an unapplied patch and source digest. It does not
judge whether deleting those lines is correct. `suggest-boundaries --field
amount --boundary 2.225 --step 0.001` returns three untested inputs with no
expected output. All four commands return `KP-E004` in Free.
