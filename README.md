<p align="center">
  <img src="assets/banner.svg" alt="KEELPIN — Consumer-Owned Behavioral Lockfile" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/keelpin/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/keelpin/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/open%20surface-MIT-59E1BE" alt="MIT Open Surface" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/ecosystems-pip%20%2B%20npm-7DD3FC" alt="pip + npm" />
  <img src="https://img.shields.io/badge/owner__decision-null-F59E0B" alt="owner_decision: null" />
</p>

> **The dependency bump is green. Did it change behavior your code relies on?**  
> **KEELPIN** pins consumer-observed properties in `behavior.lock.json`, replays Python (`pip`) and Node (`npm`) versions in isolated scratch environments, and checks whether a downstream workaround is still needed — standalone with zero `.drift/` and `owner_decision: null`.  
> **Skip it** for CVE scanning or SBOM generation; Keelpin verifies pinned consumer behavior and never authorizes upgrades, merges, or deletions.

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#editions">Editions</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#time-machine-study">Time Machine</a> ·
  <a href="#local-verification">Verification</a>
</p>

---

## 5-Second Demo

From the checkout, run offline with Python 3.11+ and Node/npm on `PATH`. No Keelpin install or `.drift/` directory is needed.

```sh
python3 -B scripts/keelpin_demo.py
```

The [Python](examples/python-pip-upgrade/README.md) and [Node](examples/node-npm-upgrade/README.md) examples use local artifacts. Their ordinary test suites pass on every version:

| Ecosystem | Bump | `keelpin compare` result | Exit |
|---|---|---|---|
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.1` | `modificato` · `regression` (`10.01 → 10.00`) | `2` |
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.2` | `preservato` | `0` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.1` | `modificato` · `regression` (`1001 → 1000`) | `2` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.2` | `preservato` | `0` |

---

## Caught in the Act

| What looks safe | Why ordinary CI misses it | What Keelpin catches |
|---|---|---|
| Green patch/minor bump | Upstream tests pass; consumer suite never asserts the edge tie-break | `modificato` with exact base-vs-candidate value diff (`exit 2`). |
| "Let's delete this old workaround" | Removing the guard passes on latest, silently breaking an older supported version | `delete-check` replays with and without the workaround across every supported version. |
| Flaky or ambiguous multi-version upgrade | Hard to tell which release introduced the behavioral shift | `bisect` (Pro) pinpoints the first breaking version in `O(log N)` isolated comparisons. |
| Incompatible wheel / ABI mismatch | Silently falls back or fails late in deployment | Preflight returns `non verificato` (`exit 1`) instead of a false pass. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="KEELPIN 4-Stage Consumer Behavioral Lock Pipeline" width="100%" />
</p>

Two checks share one engine and one native verifier:

- **24 · BEHAVIOR LOCK (`compare`)** checks the properties you pin alongside your package manifest and native lock. It reports `preservato`, `modificato`, or `non verificato` in `keelpin.compare/1`. In Git mode, it checks whether the change can be attributed to the dependency bump.
- **23 · DELETE (`delete-check`)** compares behavior with and without a workaround across the supported versions. It applies `env_vars`, `entrypoints`, or `patch` variants in scratch space and can emit a conditional certificate and unapplied drafts (`keelpin.delete-check/1`). It never edits the consumer checkout.

The consumer maintainer owns the lock and the decision. Reports carry `owner_decision: null` and `action_authority: "none"`; they do not authorize an upgrade, merge, release, or removal. Keelpin needs no registry, upstream integration, or DRIFT runtime.

## Editions

| Edition | Capabilities |
|---|---|
| Free | Local `compare` and `delete-check`, lock authoring, preflight, and offline `verify` for native reports from all editions. |
| Pro | Free plus `bisect`, `scan-workarounds`, and `batch`. |
| Enterprise | Pro plus Linux `bwrap`/`auto` and opt-in `evidence/1` exchange (RFC 8785 and OpenSSH `sshsig`). |

Install Free with [`sh install.sh`](install.sh). See the [edition matrix](EDITIONS.md) and [license terms](LICENSE-BINARY). `KP-E004` (exit `2`) means a capability is unavailable in the active edition, not that behavior changed.

## Quick Start

Run these commands from the Keelpin checkout. Set the consumer and artifact paths before running a command that uses them.

```sh
# 1. Compare two pins on one consumer snapshot (Python or Node)
./scripts/keelpin compare \
  --repo examples/python-pip-upgrade \
  --lock behavior.lock.json \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --base-version 1.0.0 --candidate-version 1.0.1 --format md

# 2. Compare a committed bump in Git
./scripts/keelpin compare \
  --repo "$CONSUMER_GIT_REPO" \
  --base HEAD^ --candidate HEAD \
  --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" --format md

# 3. Draft a lock to stdout (review mode & expected output before use)
./scripts/keelpin draft-lock \
  --repo examples/python-pip-upgrade --dependency invoice-calc \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --version 1.0.0 --version 1.0.1 \
  --fixture keelpin_fixtures/check_vat_tie.py:observe \
  --mode exact_match

# 4. Check whether a workaround is needed on supported versions
./scripts/keelpin delete-check \
  --repo evals/fixtures/delete_check/case_01_superfluous_env_vars \
  --lock behavior.lock.json \
  --find-links evals/fixtures/wheelhouse \
  --supported-version 1.8.2 --supported-version 1.9.0 \
  --format brief

# 5. Find workarounds and bisect pinned versions (Pro or Enterprise)
./scripts/keelpin scan-workarounds \
  --repo "$CONSUMER_REPO" --dependency urllib3
./scripts/keelpin bisect \
  --repo "$CONSUMER_REPO" --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" \
  --good-version 24.0 --bad-version 25.0 --format brief

# 6. Check host capabilities and the active edition
./scripts/keelpin doctor --json
```

Use `--fixtures-dir <dir>` with `--snapshot-ref HEAD` to overlay fixtures or patches without changing the checkout. See the [CLI and lock reference](references/lock-and-comparison-semantics.md) for `--python`/`--node`, `draft-lock --auto` / `--from-native-lock`, `check-fixture`, `refresh-hashes`, report formats (`--format md|json|both` or `--format brief`), and `evidence/1`. For CI, see the [reusable GitHub Action](.github/actions/keelpin-check/action.yml).

Use local mode only with trusted inputs. On Enterprise, request `--sandbox bwrap` when Linux kernel isolation is required; `--sandbox auto` can fall back to local mode.

## Time Machine Study

Retrospective checks at historical open-source commits found changes that depended on what the consumer actually observed:

- **`yargs/cliui`:** Nested npm `install_path` support turned an `env_setup_failed` into `modificato` for `string-width` `4.2.3 → 5.1.2`. The study forced a bump outside the consumer’s declared range.
- **`encode/starlette`:** Under `bwrap`, the in-process ASGI probe got a `200` with HTTPX `0.27.2`; `0.28.0` raised `TypeError` before the GET.
- **`psf/requests`:** `scan-workarounds` found `is_urllib3_1`. `delete-check` showed a change without that branch on urllib3 `1.26.20`, even though the upstream ASCII test passed.
- **`pypa/build` / `packaging`:** `keelpin bisect` located a behavior change in the `packaging` API between `24.1` and `24.2` in four comparisons. The selected Build suite reported 120 passes on each sampled release; it did not demonstrate a Build regression.

The [study](docs/time-machine-study.md) records commits, commands, digests, and both iterations. The Typer result duplicated a failure upstream tests already caught. The Jinja case stayed `non verificato`: ABI preflight diagnosed the incompatible MarkupSafe wheel, but Keelpin does not run on Python 3.10. Findings apply only to `tested_cases`, not to general compatibility.

## Local Verification

```sh
make ci
```

The gate checks reproducible Python wheels and Node tarballs, the skill package, SVG assets, the offline demo, private-key markers, the installer, the Free export (in the source checkout), and the full `evals/` suite. Run individual checks with:

```sh
make wheels-check tarballs-check skill-check svg-check
make demo check-no-keys install-check export-check
make test
```

## Status & Transparency

`v0.1.0` is the Free public-preview version (MIT Open Surface). The [T1–T5 checks](docs/t1-t5-barriers.md), [real PyPI corpus](docs/real-pypi-corpus.md), [Time Machine study](docs/time-machine-study.md), and [local shadow test](docs/shadow-pilot-local.md) provide local and retrospective evidence. They do not establish adoption or replace a prospective pilot with independent teams. See [Editions](EDITIONS.md) for the complimentary Open-Source Maintainer Grant.

- [Ecosystem decision](docs/ecosystem-decision.md) · [Lock schema](schemas/keelpin-lock.schema.json) · [Changelog](docs/CHANGELOG.md)
- [MIT license](LICENSE) · [Binary and edition terms](LICENSE-BINARY) · [Third-party notices](THIRD_PARTY_NOTICES.md)
- [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of conduct](.github/CODE_OF_CONDUCT.md)
- Artwork: [logo](assets/logo.svg) · [banner](assets/banner.svg) · [workflow](assets/workflow.svg)

