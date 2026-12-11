<p align="center">
  <img src="assets/banner.svg" alt="KEELPIN — Consumer-Owned Behavioral Lockfile" width="100%" />
</p>

<p align="center">
  Python <code>3.11+</code> · <code>0</code> dipendenze runtime · Python/<code>pip</code> &amp; Node/<code>npm</code> · <code>keelpin.lock/1</code> · <a href="EDITIONS.md">Free / Pro / Enterprise</a> · <a href="LICENSE">MIT</a> · <code>owner_decision: null</code><br />
  <strong>v0.1.0 Public Preview — Free (MIT Open Surface), standalone, zero <code>.drift/</code>.</strong>
</p>

> **Il bump minor/patch è verde. Ma le proprietà del consumer sono davvero preservate?**  
> Keelpin fissa la chiglia comportamentale del consumer in `behavior.lock.json` (`24 · BEHAVIOR LOCK` + `23 · DELETE`), confronta osservazioni deterministiche su versioni o varianti workaround isolate senza toccare il checkout e separa sempre evidenza da autorità (`owner_decision: null`, `action_authority: "none"`).

[Demo 5 secondi](#demo-in-5-secondi) · [Architettura](#architettura) · [Avvio rapido](#avvio-rapido) · [Edizioni](EDITIONS.md) · [Studio Time Machine](#studio-time-machine-su-repo-reali) · [Verifica locale](#verifica-locale) · [Stato & Trasparenza](#stato--trasparenza)

## Demo in 5 secondi

Offline, senza rete, senza `.drift/` e senza installazione:

```sh
python3 -B scripts/keelpin_demo.py
```

Esegue in ambienti isolati gli esempi [Python (`invoice-calc`)](examples/python-pip-upgrade/README.md) e [Node (`taxround`)](examples/node-npm-upgrade/README.md), dove le suite ordinarie restano verdi su tutte le versioni:

| Ecosistema | Bump | Esito `keelpin compare` | Exit |
|---|---|---|---|
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.1` | **modificato** · `regression` (`10.01 → 10.00`) | `2` |
| Python / `pip` | `invoice-calc` `1.0.0 → 1.0.2` | **preservato** · `owner_decision: null` | `0` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.1` | **modificato** · `regression` (`1001 → 1000`) | `2` |
| Node / `npm` | `taxround` `1.0.0 → 1.0.2` | **preservato** · `owner_decision: null` | `0` |

## Architettura

<p align="center">
  <img src="assets/workflow.svg" alt="KEELPIN 4-Stage Consumer Behavioral Lock Pipeline" width="100%" />
</p>

Due idee nel perimetro esatto, un solo motore e un solo verificatore:

- **24 · BEHAVIOR LOCK (`compare`)** — affianca `pyproject.toml`/`package.json` e i lock nativi con `behavior.lock.json` (`keelpin.lock/1`), emettendo su stdout la matrice deterministica `preservato / modificato / non verificato` (`keelpin.compare/1`) con controllo di attribuzione su Git.
- **23 · DELETE (`delete-check`)** — confronta *con vs senza workaround* (`env_vars`, `entrypoints`, `patch` applicata in scratch) su tutte le versioni supportate dichiarate; emette un certificato condizionale (`keelpin.delete-check/1`), bozze testuali di rimozione e bozza di lock senza mai modificare o cancellare codice.

**Standalone, zero `.drift/`:** libreria standard Python (`dependencies = []`), nessuna collaborazione upstream, nessun binario DRIFT e nessun registry centrale.

## Edizioni

| Edizione | Funzionalità |
|---|---|
| Free | `compare` e `delete-check` in modalità locale, gestione lock, preflight e `verify` dei report nativi di tutte le edizioni. |
| Pro | Free + `bisect`, `scan-workarounds` e `batch` per più lock. |
| Enterprise | Pro + sandbox Linux `bwrap`/`auto` e scambio opt-in `evidence/1` (RFC 8785 + OpenSSH `sshsig`). |

Installa Free con [`sh install.sh`](install.sh). Vedi la [matrice delle edizioni](EDITIONS.md), le [condizioni di licenza](LICENSE-BINARY) e il [pilot locale in shadow mode](docs/shadow-pilot-local.md).

## Avvio rapido

```sh
# 1. Confronto su bump Python o Node (stesso comando; --format md|json|both)
./scripts/keelpin compare \
  --repo examples/python-pip-upgrade \
  --lock behavior.lock.json \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --base-version 1.0.0 --candidate-version 1.0.1 --format md

# 2. Confronto su bump committato in Git (--base HEAD^ --candidate HEAD)
./scripts/keelpin compare \
  --repo "$CONSUMER_GIT_REPO" \
  --base HEAD^ --candidate HEAD \
  --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" --format md

# 3. Generazione bozza lock / aggiornamento digest su stdout (zero scritture nel repo)
./scripts/keelpin draft-lock \
  --repo examples/python-pip-upgrade --dependency invoice-calc \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --version 1.0.0 --version 1.0.1 --fixture keelpin_fixtures/check_vat_tie.py:observe

# 4. Verifica rimovibilità workaround sulle versioni supportate (23 · DELETE, solo evidenza)
./scripts/keelpin delete-check \
  --repo evals/fixtures/delete_check/case_01_superfluous_env_vars \
  --lock behavior.lock.json \
  --find-links evals/fixtures/wheelhouse \
  --supported-version 1.8.2 --supported-version 1.9.0 --format brief

# 5. Discovery workaround e bisect su serie di versioni (Pro o Enterprise)
./scripts/keelpin scan-workarounds --repo "$CONSUMER_REPO" --dependency urllib3
./scripts/keelpin bisect --repo "$CONSUMER_REPO" --lock behavior.lock.json \
  --find-links "$ARTIFACT_DIR" --good-version 24.0 --bad-version 25.0 --format brief

# 6. Diagnostica host ed edizione attiva
./scripts/keelpin doctor --json
```

Opzioni comuni: `--fixtures-dir <dir>` (overlay fixture/patch esterne su `--snapshot-ref HEAD` senza sporcare il checkout), `--python`/`--node`, `draft-lock --auto` / `--from-native-lock`, `check-fixture`, `--format brief` (`<= 1,5 KiB`) e [GitHub Action riutilizzabile](.github/actions/keelpin-check/action.yml). Su Enterprise, `--sandbox bwrap` richiede isolamento kernel su Linux; `--sandbox auto` può ricadere nella modalità locale, adatta solo a input fidati. Per l'adapter npm vedi [examples/node-npm-upgrade](examples/node-npm-upgrade/README.md). Per lo scambio `evidence/1` opt-in vedi [semantica e contratti](references/lock-and-comparison-semantics.md).

## Studio Time Machine su repo reali

Keelpin è stato testato retrospettivamente su **repository open source reali clonati a commit storici** (`fastapi/typer`, `encode/starlette`, `yargs/cliui`, `psf/requests`, `pallets/jinja`, `pypa/build` + `packaging`) in due iterazioni (v1 → v2):

- **Hit v2 con OS sandbox `bwrap` e overlay pulito (`--snapshot-ref HEAD --fixtures-dir`):**
  - **`yargs/cliui`** (`string-width 4.2.3→5.1.2`): da `env_setup_failed` (3,70 s in v1) a **`modificato` in 910 ms** grazie a `install_path` npm annidati ed estrazione diretta senza `npm install`.
  - **`encode/starlette`** (GET ASGI in-process, `httpx 0.27.2→0.28.0`): da `network_blocked` (7,96 s in v1) a **GET `200` sulla base e `TypeError` sul candidato** (4,93 s) sotto `bwrap --unshare-net`.
  - **`psf/requests`** (`v2.32.5`): `scan-workarounds` rileva `is_urllib3_1` in `src/requests/utils.py:140`; `delete-check` blocca la rimozione finché `urllib3 1.26.20` resta supportata (4,67 s) mentre il test ASCII upstream passava.
  - **`pypa/build` / `packaging`**: `keelpin bisect` isola la soglia semantica `24.1 → 24.2` in 4 confronti mentre 120 test offline passavano su tutte e 4 le release.
- **Limiti onesti ancora aperti:** **`pallets/jinja`** (`MarkupSafe cp310` su Python `3.14`) viene diagnosticato subito in **499 ms** come `artifact_abi_incompatible` (vs 3,22 s in v1), ma la CLI rifiuta ancora `--python` `< 3.11`; `tested_cases` protegge solo le proprietà pinnate.

Tutti i SHA, comandi, digest e risultati v1→v2 sono in [docs/time-machine-study.md](docs/time-machine-study.md).

## Verifica locale

```sh
make ci
```

Il gate locale esegue verifica bit-per-bit di wheel Python e tarball Node, validazione pacchetto skill, controllo SVG, demo offline, scansione chiavi private, controllo `install.sh`, controllo export pubblico Free MIT (quando presente nel sorgente) e l'intera suite `evals/`. Per singoli target:

```sh
make wheels-check tarballs-check skill-check svg-check demo check-no-keys install-check export-check
make test
```

## Stato & Trasparenza

`v0.1.0` è una **public preview** dell'edizione **Free (MIT Open Surface)**. I [controlli locali T1–T5](docs/t1-t5-barriers.md), il [corpus PyPI reale](docs/real-pypi-corpus.md), lo [studio Time Machine](docs/time-machine-study.md) e lo [shadow test locale](docs/shadow-pilot-local.md) documentano limiti e attriti reali e non sostituiscono un pilot prospettico su team esterni. Le edizioni **Pro** e **Enterprise** sono descritte in [EDITIONS.md](EDITIONS.md) (con **Open-Source Maintainer Grant** gratuito per repository OSS pubblici).

- [Edizioni (Free / Pro / Enterprise)](EDITIONS.md) · [Installer](install.sh) · [Decisione sull'ecosistema](docs/ecosystem-decision.md)
- [Corpus PyPI reale](docs/real-pypi-corpus.md) · [Studio Time Machine](docs/time-machine-study.md) · [Shadow test locale](docs/shadow-pilot-local.md) · [Barriere T1–T5](docs/t1-t5-barriers.md)
- [Semantica lock e confronto](references/lock-and-comparison-semantics.md) · [Schemi JSON](schemas/keelpin-lock.schema.json)
- [Licenza MIT](LICENSE) · [Termini binari & edizioni](LICENSE-BINARY) · [Avvisi terze parti](THIRD_PARTY_NOTICES.md) · [Sicurezza](.github/SECURITY.md) · [Contributi](.github/CONTRIBUTING.md) · [Changelog](docs/CHANGELOG.md) · [Codice di condotta](.github/CODE_OF_CONDUCT.md)
- Grafica locale: [logo](assets/logo.svg) · [banner](assets/banner.svg) · [diagramma del flusso](assets/workflow.svg)

