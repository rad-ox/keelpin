<p align="center">
  <img src="assets/banner.svg" alt="Keelpin — Consumer-Owned Behavioral Lockfile" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/keelpin/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/keelpin/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/open%20surface-MIT-59E1BE" alt="MIT Open Surface" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <img src="https://img.shields.io/badge/ecosystems-pip%20%2B%20npm-7DD3FC" alt="pip + npm" />
  <img src="https://img.shields.io/badge/authority-read--only-F59E0B" alt="Read-only" />
</p>

> **The dependency bump is green. Did it change behavior your code relies on?**  
> **Keelpin** lets you pin the exact library behavior your app depends on, replay Python and Node upgrades in clean scratch environments, and test whether old compatibility workarounds can safely be retired.  
> *Not a CVE scanner or SBOM tool — Keelpin checks consumer behavior and leaves every upgrade or deletion decision to you.*

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#editions">Editions</a> ·
  <a href="#local-verification">Verification</a> ·
  <a href="#explore-the-rad-ox-assurance-suite">Suite</a>
</p>

---

## 5-Second Demo

Run offline with Python 3.11+ and Node/npm on `PATH` — no installation needed:

```sh
python3 -B scripts/keelpin_demo.py
```

Both the [Python](examples/python-pip-upgrade/README.md) and [Node](examples/node-npm-upgrade/README.md) example suites pass on every version, while Keelpin catches silent rounding changes:

| Ecosystem | Upgrade | Result | Exit |
|---|---|---|---:|
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.1` | Changed · regression (`10.01 → 10.00`) | `2` |
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.2` | Preserved | `0` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.1` | Changed · regression (`1001 → 1000`) | `2` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.2` | Preserved | `0` |

---

## Caught in the Act

| What looks safe | Why ordinary CI misses it | What Keelpin catches |
|---|---|---|
| Green patch/minor bump | Upstream tests pass; consumer suite never asserts the edge case. | Reports exact base-vs-candidate value diff (`exit 2`). |
| "Let's delete this old workaround" | Removing the guard passes on latest, breaking an older supported version. | Tests with and without the workaround across every supported version. |
| Multi-version upgrade break | Hard to spot which release introduced the behavioral shift. | `bisect` (Pro) finds the first breaking version in `O(log N)` isolated runs. |
| Incompatible wheel / ABI | Silently falls back or fails late in deployment. | Preflight reports unverified (`exit 1`) instead of a false pass. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="Keelpin 4-Stage Consumer Behavioral Lock Pipeline" width="100%" />
</p>

Two focused checks share one isolated replay engine and one offline verifier:

- **Behavior Lock (`compare`):** Pins the consumer properties you care about in `behavior.lock.json`, installs base and candidate versions into clean scratch environments, and reports whether behavior is preserved, changed, or unverified.
- **Workaround Check (`delete-check`):** Tests your app with and without a compatibility workaround (`env_vars`, `entrypoints`, or `patch`) across every version you support — without ever modifying your checkout.

Every report is read-only (`owner_decision: null`) and requires no upstream registry integration.

---

## Quick Start

Install the self-contained Agent Skill + Python 3.11+ stdlib CLI in one command:

```sh
npx skills add rad-ox/keelpin
```

Or run directly from a clone (`sh install.sh` / `make install` for local CLI links):

```sh
# 1. Compare two versions on one consumer snapshot (Python or Node)
./scripts/keelpin compare \
  --repo examples/python-pip-upgrade \
  --lock behavior.lock.json \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --base-version 1.0.0 --candidate-version 1.0.1 --format md

# 2. Check whether a workaround is still needed across versions
./scripts/keelpin delete-check \
  --repo evals/fixtures/delete_check/case_01_superfluous_env_vars \
  --lock behavior.lock.json \
  --find-links evals/fixtures/wheelhouse \
  --supported-version 1.8.2 --supported-version 1.9.0 \
  --format brief

# 3. Inspect host capabilities and active edition
./scripts/keelpin doctor --json
```

<details>
<summary>Git compare, lock drafting, Pro bisect &amp; Time Machine study</summary>

### Additional Commands

```sh
# Compare a committed bump in Git
./scripts/keelpin compare \
  --repo "$CONSUMER_GIT_REPO" \
  --base HEAD^ --candidate HEAD \
  --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" --format md

# Draft a lock to stdout (review mode & expected values before use)
./scripts/keelpin draft-lock \
  --repo examples/python-pip-upgrade --dependency invoice-calc \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --version 1.0.0 --version 1.0.1 \
  --fixture keelpin_fixtures/check_vat_tie.py:observe \
  --mode exact_match

# Find workarounds and bisect pinned versions (Pro or Enterprise)
./scripts/keelpin scan-workarounds \
  --repo "$CONSUMER_REPO" --dependency urllib3
./scripts/keelpin bisect \
  --repo "$CONSUMER_REPO" --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" \
  --good-version 24.0 --bad-version 25.0 --format brief
```

See the [CLI &amp; lock reference](references/lock-and-comparison-semantics.md) and the [reusable GitHub Action](.github/actions/keelpin-check/action.yml). Use local mode only with trusted inputs; on Enterprise, request `--sandbox bwrap` for Linux kernel isolation.

### Retrospective Time Machine Study

Historical open-source checks ([full report](docs/time-machine-study.md)):

- **`yargs/cliui`:** Nested npm `install_path` turned `env_setup_failed` into a confirmed break on `string-width` `4.2.3 → 5.1.2`.
- **`encode/starlette`:** Under `bwrap`, ASGI probe returned `200` on HTTPX `0.27.2` and raised `TypeError` on `0.28.0`.
- **`psf/requests`:** `scan-workarounds` located `is_urllib3_1`; `delete-check` confirmed behavior diverged on `urllib3` `1.26.20` while upstream ASCII tests still passed.
- **`pypa/build` / `packaging`:** `bisect` isolated an API shift between `24.1` and `24.2` in 4 comparisons while Build's suite stayed green.

</details>

---

## Add to GitHub Actions (5 Lines)

Zero external dependencies — runs `pr-check`, `compare`, or `delete-check` against staged wheels/tarballs or job caches and writes a read-only summary card to `$GITHUB_STEP_SUMMARY` ([Renovate/Dependabot workflow template](templates/workflows/keelpin-check.yml), [root action](action.yml)):

```yaml
- uses: rad-ox/keelpin@v0.3.0
  with:
    mode: pr-check         # or "compare" / "delete-check"
    lock: behavior.lock.json
    artifact-cache: ${{ runner.temp }}/keelpin-artifacts
    base: HEAD^
    candidate: HEAD
```

---

## Editions

| Edition | Capabilities |
|---|---|
| **Free** | Local `compare`, `pr-check`, and `delete-check`, lock authoring, preflight, offline `verify` for all editions, and local unsigned advisory `export-evidence` / `verify-evidence` (`custody: "none"`, `advisory: true`, `keelpin.compat@1/@2`). |
| **Pro** | Free plus `bisect`, `scan-workarounds`, and `batch`. |
| **Enterprise** | Pro plus Linux `bwrap` isolation and SSHSIG signing, signed verification, and managed custody (`sshsig` / `fleet`). |

Install Free with [`sh install.sh`](install.sh). See the [edition matrix](EDITIONS.md) and [license terms](LICENSE-BINARY) (complimentary Enterprise grant for public open-source maintainers).

---

## Local Verification &amp; Status

```sh
make ci
```

Checks reproducible wheels/tarballs, skill metadata, SVG assets, the offline demo, secret scans, installer, Free export, and the full test suite. Keelpin `v0.3.0` is a Free public preview; local and retrospective studies ([T1–T5](docs/t1-t5-barriers.md), [PyPI corpus](docs/real-pypi-corpus.md), [Time Machine](docs/time-machine-study.md), [local shadow](docs/shadow-pilot-local.md)) do not replace prospective external team pilots.

---

## Explore the `rad-ox` Assurance Suite

Each tool works standalone with zero cross-dependencies:

| Problem you need to answer | Tool |
|---|---|
| Need an owner-approved behavior contract and proof-backed gate? | [**DRIFT**](https://github.com/rad-ox/drift) — contract gate |
| CI is green on a PR, but could tests miss edge cases or sibling callers? | [**Countergreen**](https://github.com/rad-ox/countergreen) — green-PR review |
| Is a completion, fix, or compatibility claim actually backed by admissible evidence? | [**Assertide**](https://github.com/rad-ox/assertide) — claim checks |
| Dependency bump is green — did consumer behavior shift or is a workaround still needed? | **Keelpin** *(You are here)* — behavioral lock |
| Need a preregistered anytime-valid statistical gate for LLM or stochastic trials? | [**Riskweir**](https://github.com/rad-ox/riskweir) — stat eval gate |
| Changing an Agent Skill — did it improve real task outcomes without regressions? | [**Tarebeam**](https://github.com/rad-ox/tarebeam) — skill evals |
| Does this ticket or spec hide a decision that changes what gets built? | [**Intentweld**](https://github.com/rad-ox/intentweld) — disambiguation |

<table>
  <tr>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/drift"><img src="https://raw.githubusercontent.com/rad-ox/drift/main/assets/icon.svg" width="36" height="36" alt="DRIFT" /><br /><strong>DRIFT</strong></a><br /><sub>Contract gate</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/countergreen"><img src="https://raw.githubusercontent.com/rad-ox/countergreen/main/assets/icon.svg" width="36" height="36" alt="Countergreen" /><br /><strong>Countergreen</strong></a><br /><sub>Green-PR review</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/assertide"><img src="https://raw.githubusercontent.com/rad-ox/assertide/main/assets/icon.svg" width="36" height="36" alt="Assertide" /><br /><strong>Assertide</strong></a><br /><sub>Claim checks</sub></td>
    <td align="center" valign="top" width="14.2%"><img src="assets/icon.svg" width="36" height="36" alt="Keelpin" /><br /><strong>Keelpin</strong><br /><sub><em>You are here</em></sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/riskweir"><img src="https://raw.githubusercontent.com/rad-ox/riskweir/main/assets/icon.svg" width="36" height="36" alt="Riskweir" /><br /><strong>Riskweir</strong></a><br /><sub>Stat eval gate</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/tarebeam"><img src="https://raw.githubusercontent.com/rad-ox/tarebeam/main/assets/icon.svg" width="36" height="36" alt="Tarebeam" /><br /><strong>Tarebeam</strong></a><br /><sub>Skill evals</sub></td>
    <td align="center" valign="top" width="14.2%"><a href="https://github.com/rad-ox/intentweld"><img src="https://raw.githubusercontent.com/rad-ox/intentweld/main/assets/icon.svg" width="36" height="36" alt="Intentweld" /><br /><strong>Intentweld</strong></a><br /><sub>Disambiguation</sub></td>
  </tr>
</table>

[Ecosystem decision](docs/ecosystem-decision.md) · [Lock schema](schemas/keelpin-lock.schema.json) · [Changelog](docs/CHANGELOG.md) · [MIT License](LICENSE) · [Binary terms](LICENSE-BINARY) · [Notices](THIRD_PARTY_NOTICES.md) · [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md)

