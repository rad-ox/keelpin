# Changelog

## v0.1.0 — Local prototype

- **Slice 0:** Defined the consumer-owned behavioral lock and built synthetic Python/pip fixtures plus an [offline real-PyPI corpus](real-pypi-corpus.md) of six behavior changes and two compatible controls.
- **Slice 1:** Added deterministic `compare` and native `verify`, plus `validate-lock`, `draft-lock`, and `refresh-hashes`. Drafting and hash refresh emit a proposed lock; they do not edit the consumer lock.
- **Countergreen follow-up:** Made the verifier reject conclusive rows backed by unverified target or transitive artifacts and added regression coverage.
- **Slice 2:** Added `delete-check` to evaluate declared workarounds and produce unapplied removal drafts for owner review.
- **Slice 3:** Added the offline Node/npm adapter, opt-in `evidence/1` (`keelpin.compat@1`), and [local T1–T5 checks](t1-t5-barriers.md). Added an offline four-case demo, CI, and an allowlisted local MIT export from the source checkout.
- **Tier S hardening & UX:** Added native lockfile hydration (`uv.lock`, `requirements.lock`, `poetry.lock`, `package-lock.json` v2/v3 with nested `install_path`), direct stdlib `.tgz` extraction (~4.5 ms), PEP 425 wheel ABI preflight (`artifact_abi_incompatible`), `--python`/`--node` selectors, transport-aware runners (allowing `AF_UNIX`/ASGI while blocking IP/DNS egress), Linux `bwrap --unshare-net` OS sandbox (`--sandbox auto|bwrap|local`), `--fixtures-dir` external overlays + `src/` auto-path, `scan-workarounds`, `bisect`, `doctor`, `check-fixture`, `--format brief`, reusable GitHub Action, and [Time Machine v1→v2 validation](time-machine-study.md).

- **Editions:** Separated the Free native evaluator/verifier, Pro discovery/bisect/batch, and Enterprise sandbox and signed evidence interop. Free exports mechanically check edition denial (`KP-E004`) and native verification. See the [local shadow test](shadow-pilot-local.md) for a no-authority integration check.

These are local milestones. External pilots and publication have not been completed or authorized.
