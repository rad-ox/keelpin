# Corpus offline di upgrade PyPI reali — Slice 0

**Stato:** criterio locale del corpus PyPI reale coperto da 6 bump con variazioni consumer e 2 controlli compatibili, riprodotti su CPython 3.14.10. Non è una dichiarazione di compatibilità generale dei pacchetti né un'autorizzazione al pilot esterno. Le barriere M4/S4/T1–T5 restano tracciate separatamente nel [perimetro e roadmap](../PERIMETER_AND_ROADMAP.md).

## 1. Perimetro e metodo

- Ecosistema: [Python + pip](ecosystem-decision.md). Gli artefatti in [`wheelhouse/`](../evals/fixtures/real_pypi/wheelhouse/) provengono da PyPI senza ricostruzione o modifica. Sono 20 wheel pure Python (`py3-none-any` o `py2.py3-none-any`), per **3.353.474 byte** (circa 3,20 MiB). I lock dichiarano Python 3.11–3.14; la verifica locale qui riportata riguarda Python 3.14.
- I [consumer di prova](../evals/fixtures/real_pypi/cases/) riproducono contratti applicativi plausibili, non incidenti attribuiti a consumer esterni. Per ogni caso il changelog o l'issue documenta il cambio upstream; `case_meta.json` collega le release PyPI, la fonte upstream e il requisito applicativo modellato. Anche una correzione upstream può invalidare un'osservazione che il consumer deve preservare.
- Il replay esegue `pip check` e i test ordinari (inclusi controlli sulla forma dei risultati) per entrambe le versioni in ambienti isolati. Poi confronta la stessa copia consumer con pin distinti e valida il report con `verify`, `--repo` e `--find-links`. Il [gold](../evals/fixtures/real_pypi/gold_expected.json) è separato dai consumer e dai report e fissa le osservazioni esatte. Nessuna decisione è presa per l'owner.
- Il corpus sintetico resta separato: serve a esercitare il protocollo e i percorsi fail-closed (ad esempio fixture mancante e digest errato), non a provare differenze fra release PyPI reali.

## 2. Casi e risultati

| Caso e bump | Proprietà consumer osservata (base → candidato) | Perché la suite ordinaria resta verde |
| --- | --- | --- |
| Click `8.1.8` → `8.2.0` (minor, [#2322](https://github.com/pallets/click/issues/2322)) | **`modificato`**: lo slug pubblico che usa uno scheduler passa da `export-command` a `export`; Click ora rimuove il suffisso `_command`. | In entrambi i casi l'indice contiene un solo slug valido. |
| python-dateutil `2.8.1` → `2.8.2` (patch, [#1128](https://github.com/dateutil/dateutil/pull/1128)) | **`modificato`**: l'elaborazione storica delle `09:00` del 1º aprile 2021 in `Africa/Juba` produce `06:00Z` → `07:00Z`. Cambia il database dei fusi nel wheel, non quello di sistema. | Un orario in `Etc/UTC` produce la stessa riga di schema corretto. |
| Markdown `3.5.2` → `3.6` (minor, [changelog](https://github.com/Python-Markdown/markdown/blob/3.6/docs/changelog.md#refactor-toc-sanitation)) | **`modificato`**: il titolo con nota cambia ID e testo nell'indice: `service-status1` / `Service status1` → `service-status` / `Service status`. Un link già pubblicato non corrisponde più. | Il titolo semplice (senza nota) conserva ID, testo e forma. |
| packaging `24.1` → `24.2` (minor nello schema numerico CalVer, [#794](https://github.com/pypa/packaging/pull/794)) | **`modificato`**: con vincolo `<3.0b2`, l'elenco stabile del rollout passa da `[]` a `["3.0b1"]`; viene ammessa una prerelease prima esclusa. | Gli intervalli con soli candidati stabili producono l'elenco atteso. |
| Rich `13.9.1` → `13.9.2` (patch, [#3517](https://github.com/Textualize/rich/issues/3517)) | **`modificato`**: la metrica `37` conserva il testo ma passa da `colored: false` a `colored: true` con la correzione dell'evidenziazione della tabella. | Il testo e il tipo booleano del campo colore rimangono invariati. |
| urllib3 `2.2.1` → `2.2.2` (patch, [#3122](https://github.com/urllib3/urllib3/issues/3122)) | **`modificato`**: `read(-1)` su uno stream in memoria passa dalla riga di errore `RuntimeError` al contenuto completo `parcel`. | Una lettura di tre byte produce ancora `par` e nessun errore. |
| idna `3.8` → `3.10` (minor, [changelog](https://github.com/kjd/idna/blob/v3.10/HISTORY.rst#310-2024-09-15)) | **`preservato`**: la chiave DNS UTS #46 per `BÜCHER.Example` resta `xn--bcher-kva.example`. | Un hostname ASCII con maiuscole entra ancora nel registro in minuscolo. |
| urllib3 `2.2.2` → `2.2.3` (patch, [changelog](https://github.com/urllib3/urllib3/blob/2.2.3/CHANGES.rst#223-2024-09-12)) | **`preservato`**: `HTTPS://EDGE.Example/staging/../jobs?q=active` produce ancora la coppia `https://edge.example` e `/jobs?q=active`. | Il percorso canonico semplice `/health` conserva origine e target. |

## 3. Grafo e inventario SHA-256

Le frecce indicano `Requires-Dist`; i pin in `pinned_versions[].dependencies[]` appiattiscono la chiusura e sono identici sui due lati, così la differenza osservata è attribuibile al wheel oggetto del bump.

- Click → `colorama==0.4.6` (dipendenza con marker Windows; pin incluso su tutti gli host per usare un solo lock portabile).
- python-dateutil → `six==1.17.0`.
- Rich → `markdown-it-py==3.0.0` → `mdurl==0.1.2`; Rich → `Pygments==2.19.2`.
- Markdown, packaging, idna e urllib3: nessuna dipendenza attiva per Python 3.11–3.14 senza extra.

I digest sono stati confrontati con i valori pubblicati dall'API JSON di PyPI per gli stessi nomi di file.

| Wheel | SHA-256 |
| --- | --- |
| `Markdown-3.5.2-py3-none-any.whl` | `d43323865d89fc0cb9b20c75fc8ad313af307cc087e84b657d9eec768eddeadd` |
| `Markdown-3.6-py3-none-any.whl` | `48f276f4d8cfb8ce6527c8f79e2ee29708508bf4d40aa410fbc3b4ee832c850f` |
| `click-8.1.8-py3-none-any.whl` | `63c132bbbed01578a06712a2d1f497bb62d9c1c0d329b7903a866228027263b2` |
| `click-8.2.0-py3-none-any.whl` | `6b303f0b2aa85f1cb4e5303078fadcbcd4e476f114fab9b5007005711839325c` |
| `colorama-0.4.6-py2.py3-none-any.whl` | `4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6` |
| `idna-3.8-py3-none-any.whl` | `050b4e5baadcd44d760cedbd2b8e639f2ff89bbc7a5730fcc662954303377aac` |
| `idna-3.10-py3-none-any.whl` | `946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3` |
| `markdown_it_py-3.0.0-py3-none-any.whl` | `355216845c60bd96232cd8d8c40e8f9765cc86f46880e43a8fd22dc1a1a8cab1` |
| `mdurl-0.1.2-py3-none-any.whl` | `84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8` |
| `packaging-24.1-py3-none-any.whl` | `5b8f2217dbdbd2f7f384c41c628544e6d52f2d0f53c6d0c3ea61aa5d1d7ff124` |
| `packaging-24.2-py3-none-any.whl` | `09abb1bccd265c01f4a3aa3f7a7db064b36514d2cba19a2f694fe6150451a759` |
| `pygments-2.19.2-py3-none-any.whl` | `86540386c03d588bb81d44bc3928634ff26449851e99741617ecb9037ee5ec0b` |
| `python_dateutil-2.8.1-py2.py3-none-any.whl` | `75bb3f31ea686f1197762692a9ee6a7550b59fc6ca3a1f4b5d7e32fb98e2da2a` |
| `python_dateutil-2.8.2-py2.py3-none-any.whl` | `961d03dc3453ebbc59dbdea9e4e11c5651520a876d0f4db161e8674aae935da9` |
| `rich-13.9.1-py3-none-any.whl` | `b340e739f30aa58921dc477b8adaa9ecdb7cecc217be01d93730ee1bc8aa83be` |
| `rich-13.9.2-py3-none-any.whl` | `8c82a3d3f8dcfe9e734771313e606b39d8247bb6b826e196f4914b333b743cf1` |
| `six-1.17.0-py2.py3-none-any.whl` | `4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274` |
| `urllib3-2.2.1-py3-none-any.whl` | `450b20ec296a467077128bff42b73080516e71b56ff59a60a02bef2232c4fa9d` |
| `urllib3-2.2.2-py3-none-any.whl` | `a448b2f64d686155468037e1ace9f2d2199776e17f0a46610480d311f73e3472` |
| `urllib3-2.2.3-py3-none-any.whl` | `ca899ca043dcb1bafa3e262d73aa25c465bfb49e0bd9dd5d59f1d0acba2f8fac` |

## 4. Riproduzione locale

Dal root del repo, con `pip` disponibile per l'interprete che avvia il replay:

```sh
python3 -B -m unittest evals/test_real_pypi_corpus.py -v
python3 -B scripts/validate_skill.py --skill-dir . --json
```

Il replay usa solo il wheelhouse locale (`--no-index --no-deps --require-hashes`); la cache temporanea di `compare` e i report restano fuori dalle directory consumer. Per riscaricare un wheel, usare PyPI e un pin esatto, quindi confrontare il SHA-256 con l'inventario (non rigenerare i lock per accettare un digest diverso):

```sh
python3 -m pip download --only-binary=:all: --no-deps --index-url https://pypi.org/simple \
  --dest evals/fixtures/real_pypi/wheelhouse 'rich==13.9.2'
```
