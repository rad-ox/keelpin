# Pinned CLI Behavioral Examples (`ecosystem: "cli"`)

Keelpin's native `cli` adapter verifies **behavioral consumer properties** of
pinned single-binary developer tools (such as linters like `vlint` or contract
CLIs like `drift`) before accepting a toolchain bump—never trivial `--version`
comparisons.

> **Scope boundary:** `ecosystem: "cli"` stages flat executable binaries via
> `KEELPIN_CLI_BIN` / `KEELPIN_CLI_BIN_DIR`. For multi-file compiler
> distributions (e.g. V + `vlib`) see [`../v-pilot/`](../v-pilot/), and for
> native C shared-library SDKs (headers + `.so`/`.dylib`, e.g. `libonnxruntime`)
> see [`../c-abi-pilot/`](../c-abi-pilot/).

## Included offline worked examples

1. **[`linter-cli/`](linter-cli/)** (`vlint`-style linter bump):
   - Verifies that a pinned linter still catches a known manual-memory leak rule
     with the expected diagnostic category/code and non-zero exit status, while
     preserving zero false positives (`exit 0`) on a clean control file.
   - `0.3.5` → `0.3.6`: `preservato` (`exit 0`).
   - `0.3.5` → `0.3.7`: `modificato` / `regression` (`exit 2`, rule silently dropped).

2. **[`contract-cli/`](contract-cli/)** (`drift`-style contract CLI bump):
   - Verifies `version --json` capability reporting (`effective_edition`,
     `capabilities`) and `review --detail guided --as json` schema contract
     (`drift.guided/1`, nested `review_snapshot.review_ref`, `exit 1` on
     unapproved contract).
   - `0.16.1` → `0.16.2`: `preservato` (`exit 0`).
   - `0.16.1` → `0.16.3`: `modificato` / `regression` (`exit 2`, `review_ref` moved out of `review_snapshot`).

## Replay locally (offline)

```sh
python3 -B scripts/keelpin.py compare \
  --repo examples/pinned-cli-upgrade/linter-cli \
  --lock behavior.lock.json \
  --find-links examples/pinned-cli-upgrade/linter-cli/bins \
  --base-version 0.3.5 --candidate-version 0.3.6 --format brief

python3 -B scripts/keelpin.py compare \
  --repo examples/pinned-cli-upgrade/contract-cli \
  --lock behavior.lock.json \
  --find-links examples/pinned-cli-upgrade/contract-cli/bins \
  --base-version 0.16.1 --candidate-version 0.16.2 --format brief
```
