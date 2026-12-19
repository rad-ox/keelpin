# V ecosystem spike: library pins and compiler workarounds

**Decision:** keep V out of the native CLI and its v1 schemas for now. The
[local pilot](../examples/v-pilot/run.py) runs both protocols against real V
binaries, not against Keelpin's Python/Node adapter or native verifier.
[`keelpin_core.py`](../scripts/keelpin_core.py) validates only Python and Node.

## Lane A · 24 BEHAVIOR LOCK (`compare`)

Pin the library, not the compiler. For example, at `radoxv/search@90b2939`,
[`v.mod`](https://github.com/radoxv/search/blob/90b2939e561521e0a18c4313e52897a3398f8ba9/v.mod#L16)
declares the storage URL, while
[`ci.yml`](https://github.com/radoxv/search/blob/90b2939e561521e0a18c4313e52897a3398f8ba9/.github/workflows/ci.yml#L20)
supplies `radoxv/storage@v0.1.2:storage`. That annotated tag peels to
`b259d2ffc6099ca3c026cac3764e71cc778300fd`. A URL is not a pin; a tag is a
human label rather than the identity used for offline replay.

For a future adapter, accept an explicit manifest of import paths, local
artifact digests and resolved Git commits. Record the declaration and pin
sources separately. Stage the full, verified dependency closure under separate
`VMODULES` roots. Keep compiler, C backend, flags, platform, fixture, consumer
snapshot, and all other library pins fixed. Unsupported imports, unresolved
pins, mismatched digests, setup/compile failures and an unproven baseline are
not semantic regressions. Don't add an ad hoc YAML/`v.mod` parser or infer a
general V lock format from one reusable workflow.

**Observed:** on V `0.5.3 c53fad0`, the fixture module's old commit
`a0116d0b8b6af1dbcbd3c7fd618ed74e98ad768d` returned `/accounts/` (exit 0);
the new commit `821f1f81a85d6c9aac1dd2af15f93c5eeda02b10` returned
`/accounts` (consumer exit 42). Both builds succeeded, and the ordinary
`/accounts` control passed on both. A trailing slash matters to this
consumer's signed path. The synthetic change had no public signature change.

## Lane B · 23 DELETE (`delete-check`)

Pin the compiler, not a library tag. Each supported compiler release needs
both `present` and `absent` cells for the same consumer, dependency closure,
property, and environment. Bind compiler distribution (including `vlib`),
backend/C toolchain, flags, platform, and the exact workaround selector. An
absent cell can only support removal if the present baseline passes and the
absent run preserves the same property. A missing baseline, compiler, cell, or
unverified input blocks that conclusion; a demonstrated failure without the
workaround keeps it needed on that tested cell.

**Observed:** V `0.5.3 c53fad0` and `0.5.2 7647ce1` passed all four cells
for a deliberately redundant whitespace normalization workaround. The pilot
verified the report's cell coverage, compiler pins, outputs, and no-authority
fields. This isn't a claim about an actual V compiler bug or untested release.
`owner_decision: null` and `action_authority: "none"` apply to both lanes.
No green matrix may authorize automatic removal.

## Lane C · Real V 0.5.3 → Next V (`0.5.4` / `0.6.0` / `1.0.0`) `-gc none` LSan Workaround Matrix

`examples/v-pilot/run.py` now includes three real `-gc none` LeakSanitizer
compiler workaround probes (`vlang/v#33658`, `vlang/v#33697`, `vlang/v#35004`)
evaluated across every supplied compiler's `(present, absent)` cells (12 cells
for a 2-compiler matrix). `parse_v_release()` accepts any SemVer `X.Y.Z` or
pre-release `X.Y.Z-rc.N` (so `0.5.4`, `0.6.0`, `1.0.0`, and release candidates
work with zero code changes), and `compiler_metadata()` hashes not only the `v`
binary, but also the sibling `vlib/{builtin,os}` tree, the pinned C compiler
binary + version line, and host platform (`gc_mode: "none"`,
`LSAN_OPTIONS=exitcode=23`).

- **Classification (fail-closed):** `non_verificato` on incomplete matrices or
  failing `present` baseline (including syntax/stdlib breaking changes on a
  major `0.6.0` or `1.0.0` compiler jump); `still_needed` if any supported
  compiler fails `absent`; `removable_on_tested_matrix` only when every
  supported compiler passes both `present` and `absent` (still
  `owner_decision: null`, `action_authority: "none"`).

## Replay and limits

With Python 3.11+, Git, `gcc` (with ASan/LSan) and one or two V releases locally:

```sh
# Single-compiler baseline check (confirms present passes / absent leaks on 0.5.3):
V_C_ERROR_BUG_REPORT_DISABLED=1 python3 -B examples/v-pilot/run.py --workarounds-only

# Full two-compiler 12-cell 23-DELETE matrix (e.g., 0.5.3 + 0.5.4):
V_C_ERROR_BUG_REPORT_DISABLED=1 python3 -B examples/v-pilot/run.py --v /path/to/v053 --second-v /path/to/v054
```

The default `v` comes from `PATH`; `--v` overrides it. The runner emits JSON
and removes its scratch clones and build directories. It binds `v`, core `vlib`,
and the C compiler binary, but does not bind the OS libc/kernel image; native
V/C-ABI adapters remain outside `keelpin.lock/1` v1 schemas until external
pilot validation closes.
