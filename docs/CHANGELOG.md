# Changelog

## v0.1.0 — Free public preview

- **Behavior locks:** `compare` checks consumer-owned properties on pinned Python/pip and Node/npm versions. Native results remain `preservato`, `modificato`, and `non verificato`. `verify` rejects conclusive rows backed by unverified target or transitive artifacts.
- **Lock authoring:** Added `validate-lock`, `draft-lock`, and `refresh-hashes`. Drafts and digest updates do not overwrite the consumer lock. Native lock hydration supports `uv.lock`, `requirements.lock`, `poetry.lock`, and `package-lock.json` v2/v3, including nested `install_path`.
- **Workaround checks:** `delete-check` compares with and without a workaround on supported pins and can draft an unapplied removal for owner review. Reports carry `owner_decision: null` and `action_authority: "none"`.
- **Offline execution:** Added direct npm `.tgz` extraction, wheel ABI preflight (`artifact_abi_incompatible`), runtime selectors (`--python`, `--node`), local `AF_UNIX`/ASGI support with IP and DNS guards, fixture overlays (`--fixtures-dir`), automatic `src/` discovery, `doctor`, `check-fixture`, and `--format brief`.
- **Editions:** Free runs local checks and verifies native reports from all tiers. Pro adds `bisect`, `scan-workarounds`, and `batch`. Enterprise adds Linux Bubblewrap isolation (`--sandbox bwrap|auto`) and opt-in `evidence/1` (`keelpin.compat@1`) via `export-evidence` and `verify-evidence`. Unavailable capabilities return `KP-E004` with exit `2`. See the [edition matrix](../EDITIONS.md).
- **Distribution and evidence:** Added the [offline demo](../README.md#5-second-demo), a [GitHub Action](../.github/actions/keelpin-check/action.yml), CI, and an allowlisted local MIT export. The [real PyPI corpus](real-pypi-corpus.md) covers six changes and two compatible controls. The [T1–T5 checks](t1-t5-barriers.md), [Time Machine study](time-machine-study.md), and [shadow test](shadow-pilot-local.md) record local results and limits.

These are local milestones, not evidence of an external pilot or authorization to publish.
