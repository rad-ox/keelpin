# Scelta dell'ecosistema iniziale — Python (`pyproject.toml` + `pip`)

**Stato:** decisione tecnica per Slice 0 e Slice 1. Questo documento non dichiara chiusa alcuna barriera di pilot esterno né sostituisce i casi upstream reali richiesti prima dell'apertura dello Slot 2.

## 1. Decisione

Keelpin adotta **Python (`pyproject.toml` + `pip`)** come unico ecosistema e unico package manager per la Slice 0 e la Slice 1.

## 2. Motivazioni tecniche e operative

1. **Coerenza con il motore stdlib Python 3.11+:** `scripts/keelpin_core.py` usa solo la libreria standard (`tomllib`, `venv`, `hashlib`, `zipfile`, `subprocess`, `json`). Analizzare `pyproject.toml` con `tomllib` non richiede dipendenze terze parti né bridge cross-runtime.
2. **Installazione offline, ermetica e hash-verificata senza un secondo solver:** `python3 -m venv --without-pip <tmp>` seguito da `python3 -m pip --python <tmp>/bin/python install --no-index --find-links <wheelhouse> --no-deps --require-hashes` utilizza il package manager nativo `pip`, non contatta PyPI, non modifica il checkout del consumer e verifica nativamente i digest SHA-256 degli artefatti `.whl` (PEP 427).
3. **Esecuzione rapida e isolata:** ogni coppia di ambienti scartabili (`base` / `candidate`) si prepara in sotto-secondi e consente l'esecuzione delle fixture consumer con `python -I`, ambiente ripulito da credenziali/proxy (`TZ=UTC`, `PYTHONHASHSEED=0`, `LC_ALL=C.UTF-8`), timeout esplicito e blocco egress socket a livello Python.
4. **Riproducibilità cross-platform degli artefatti:** i wheel pure-Python (`py3-none-any`) hanno struttura ZIP deterministica (timestamp e permessi normalizzati), rendendo verificabili bit-per-bit sia gli esempi sia il corpus locale.
5. **Secondo ecosistema rinviato alla Slice 3:** Node (`package.json` + lockfile nativo) resta il candidato naturale per la Slice 3 via adapter dedicato, senza duplicare motore, schema o verificatore.

Per V, si veda lo [spike separato per bump di libreria e workaround del compilatore](v-ecosystem-spike.md); non aggiunge un adapter al CLI.

## 3. Trasparenza epistemica sul corpus della Slice 0

- Il corpus in `evals/fixtures/` contiene **6 bump minor/patch nominalmente compatibili** con suite ordinaria e controlli di schema verdi che rompono silenziosamente una proprietà consumer, **2 controlli positivi compatibili** (`preservato`) e **1 caso con fixture mancante** (`non verificato`), oltre ai casi fail-closed (digest errato, artefatto mancante, due fallimenti uguali, modifica non attribuibile del consumer, timeout, blocco rete).
- Ogni caso di rottura modella una classe documentata di regressione silenziosa dell'ecosistema Python (coercizione booleana YAML 1.1/1.2, gestione timezone su timestamp ISO naive, cambio modalità di arrotondamento `ROUND_HALF_UP`→`ROUND_HALF_EVEN`, rimozione trailing slash nella canonicalizzazione URL/HMAC, filtraggio di stringhe vuote `""` nei query parameter, cambio ordine chiavi JSON sui byte canonici).
- **Limite esplicito:** gli artefatti in `evals/fixtures/wheelhouse/` sono riproduzioni ermetiche offline (`provenance.kind: "hermetic_reproduction"`), costruite per garantire verifica ripetibile senza rete e senza ridistribuire binari terzi. Validano il motore deterministico e il protocollo di confronto, ma non sostituiscono il [replay su pacchetti upstream PyPI](real-pypi-corpus.md) né i [prerequisiti del pilot esterno](t1-t5-barriers.md).
