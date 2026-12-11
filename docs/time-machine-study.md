# Time Machine: cinque consumer open source a commit storici

## Aggiornamento Time Machine v2 (dopo gli interventi Tier S)

Replay dell'11 dicembre 2026 su Linux x86-64, con il codice Tier S del checkout di lavoro. I confronti e i `delete-check` hanno usato `--snapshot-ref HEAD`, fixture e lock esterni, due ripetizioni e nessuna cache persistente. I checkout sono rimasti puliti (`git status --porcelain --untracked-files=all` vuoto); i report completi identificano il sorgente come `git_commit`, non includono l'overlay nel commit e ne verificano separatamente i digest. I tempi v2 sono misure di parete, dall'avvio all'uscita della CLI, inclusi setup e avvio del sandbox ma esclusi download e `verify`. Sono singoli run, non un benchmark controllato. Typer non è stato rieseguito.

| Repo / caso | v1: esito e tempo | v2: esito e tempo | Funzione Tier S esercitata | Limite osservato |
|---|---|---|---|---|
| `yargs/cliui` | `non verificato`, `env_setup_failed` (3,699963 s) | `modificato` (973,521 ms `brief`; 909,505 ms JSON) | Grafo npm annidato, estrazione diretta, overlay, `bwrap` | Hoisting forzato fuori dal range SemVer del consumer |
| `encode/starlette` — GET ASGI | `non verificato`, `network_blocked` (7,963874 s) | `modificato` (4 929,144 ms) | Socket locali, `bwrap`, overlay e `--python` 3.12.7 | HTTPX 0.28.0 fallisce prima del GET, nel costruttore |
| `pallets/jinja` | `non verificato`, `env_setup_failed` su 3.14 (3,216304 s) | `non verificato`, `artifact_abi_incompatible` su 3.14 (498,692 ms); 3.10 rifiutato (764,650 ms) | Preflight ABI, `--python`, overlay | La CLI rifiuta l'interprete richiesto dai wheel; riproduzione 3.10 solo esterna |
| `psf/requests` | `modificato` nella matrice (6,672738 s); `preservato` solo con 2.5.0 (3,890765 s) | Stessi verdetti (4 667,210 ms e 3 253,460 ms) | `scan-workarounds`, `delete-check`, overlay, percorso `src/` automatico | Import nella fixture da fare al caricamento; nessuna licenza di rimozione |
| `pypa/build` / `packaging` | Non eseguito | Ultima invariata `24.1`, primo cambio `24.2` (8 731,403 ms `brief`; 9 213,967 ms JSON) | `bisect` su quattro release PyPI, `bwrap` | Quattro confronti totali, di cui due ai punti medi; cambiamento semantico, non CVE |

### Evidenza per caso

- **cliui 8.0.1, `a214f7ee`, `string-width` 4.2.3 → 5.1.2.** `draft-lock` più chiusura esatta dichiarata in `base_artifacts` e `dependencies`: nel candidato `node_modules/wrap-ansi/node_modules/` contiene `string-width@4.2.3` e `strip-ansi@6.0.1`; `strip-ansi@7.1.0` è sotto `node_modules/string-width/node_modules/`, con il proprio `ansi-regex@6.1.0`. Il lock mantiene `strip-ansi@6.0.1` anche alla radice. L'estrattore ha quindi potuto preparare l'albero dai soli tarball locali, senza `npm install`. `render.mjs` è rimasto nell'overlay `overlays/cliui/`; rispetto a v1 cambia solo il riferimento relativo al build perché la fixture è montata alla radice. Risultato: `{"rendered":"hello     world"}` → `{"code":null,"exception":"TypeError","message":"mixin.stringWidth is not a function"}`, `observation_changed`, exit `2` in entrambi i formati. È lo stesso sintomo del controllo esterno v1 in Node 24, non la prova che un aggiornamento SemVer ordinario produca questo albero.
- **Starlette 0.36.3, `be4f3e11`, HTTPX 0.27.2 → 0.28.0.** È la fixture v1 `inprocess_get.py` senza cambi al codice: anche il controllo statico `check-fixture` ha dato `ok: true` (nessuna esecuzione). Con `--python` su CPython `3.12.7` e `--sandbox bwrap`, la base dà `{"body":"ok","status":200}` e il candidato `{"error":"TypeError: Client.__init__() got an unexpected keyword argument 'app'"}` (`observation_changed`, exit `2`). Il GET in memoria non è più bloccato: il runner consente `AF_UNIX` e `socketpair` per l'event loop, mentre il report indica `blocked_os_network_namespace`. Questo non dimostra l'accesso a un server su loopback IP né l'esecuzione di un GET sul candidato.
- **Jinja 2.11.3, `cf215390`, MarkupSafe 2.0.1 → 2.1.0.** Con gli stessi wheel `cp310` di v1, il preflight su CPython `3.14.10` ha verificato i digest e rifiutato entrambi i wheel prima di eseguire le fixture (`executed: false`, `null → null`, exit `1`). Il dettaglio identifica `cp310` contro `cp314/linux_x86_64` e dice «pass --python pointing to a compatible interpreter». Il tentativo con CPython `3.10.17` tramite `--python`, stesso lock, snapshot e overlay, è però uscito con `3`, senza JSON: `cannot inspect selected --python runtime: Python 3.11 or newer is required`. **Nessun rilevamento comportamentale nativo su 3.10.** Il controllo separato, con la stessa fixture in venv 3.10 sotto `bwrap --unshare-net`, sorgenti indicati tramite `PYTHONPATH` e nessun `sys.path.insert`, ha riprodotto `{"rendered":"&lt;x&gt;"}` → `{"import_error":"markupsafe","missing_soft_unicode":true}`. Un import non catturato nello stesso controllo conferma `ImportError: cannot import name 'soft_unicode' from 'markupsafe'` (exit `0 → 1`). Non è una convalida del percorso automatico per Jinja.
- **Requests v2.32.5, `b25c87d7`, urllib3 1.26.20 e 2.5.0.** `scan-workarounds --dependency urllib3 --json` ha emesso 14 candidati in 338,035 ms: in `src/requests/utils.py:140` ha segnalato proprio `if not is_urllib3_1 and isinstance(o, str):` come `version_branch` con `confidence: high`; non ha generato la patch né determinato che si possa rimuoverla. Il lock usa la patch v1, anch'essa in overlay. Con l'import di Requests dentro `probe`, come in v1, entrambi i `delete-check` hanno dato `network_blocked` (`4 215,083 ms` e `3 024,866 ms`, exit `1`): urllib3 prova a creare un socket IPv6 durante l'import. Spostando il solo import a livello di modulo, il runner nega quella creazione anche in caricamento ma non scambia il probe intercettato da urllib3 per egress. Non servono `sys.path.insert`, installazione di Requests o invio del `POST`. `Content-Length` con/senza workaround: `"1"` → `"2"` su 1.26.20 (`modificato`), `"2"` → `"2"` su 2.5.0 (`preservato`). La matrice mista esce con `2` e `removable_on_tested_matrix: false`; la matrice solo 2.5.0 esce con `0` e `removable_on_tested_matrix: true`.

I cinque JSON finali di `compare`/`delete-check` (cliui, Starlette, Jinja 3.14 e le due matrici Requests) sono stati riletti con `verify --repo … --find-links … --report … --lock … --fixtures-dir … --json`: tutti exit `0`, `ok: true`, zero errori. `verify` controlla il report e i suoi vincoli, non ripete la fixture né converte il rifiuto ABI in una prova del comportamento. I report usano `bwrap_os_sandbox_unshare_net` e `blocked_os_network_namespace`; per Jinja 3.14 la modalità era selezionata ma non c'è stata esecuzione della fixture.

### Bisect: cambiamento semantico con controlli ordinari verdi

Il [changelog di `packaging` 24.2](https://github.com/pypa/packaging/blob/24.2/CHANGELOG.rst) documenta la correzione del rilevamento delle prerelease per `>` e `<` ([#794](https://github.com/pypa/packaging/issues/794)). A parità di input, `SpecifierSet(">1.0.dev1").contains("1.0.dev2")` restituisce `false` su 24.0 e 24.1, `true` su 24.2 e 25.0. È una correzione upstream che cambia silenziosamente un booleano: «breaking» qui significa divergenza dall'osservazione della base, non regressione della libreria né patch di sicurezza. La fixture usa direttamente l'API di `packaging`; il checkout di [Build 1.2.2.post1](https://github.com/pypa/build/commit/2f667024a90718da24c5bdfdb264944436adf82e) fornisce il manifest che dichiara la dipendenza e i test di controllo, non un guasto dimostrato in Build.

I quattro wheel ufficiali `packaging-{24.0,24.1,24.2,25.0}-py3-none-any.whl` sono stati scaricati in `wheels/bisect` e i relativi SHA-256 confrontati con quelli dell'API PyPI. Su CPython `3.12.7`, lo stesso `bisect --good-version 24.0 --bad-version 25.0 --snapshot-ref HEAD --fixtures-dir … --sandbox bwrap` in `brief` e JSON ha dato `completion_state: completed`, exit `0`, `last_good_version: 24.1`, `first_breaking_version: 24.2`. Ordine effettivo: `24.0 preservato`, `25.0 modificato`, `24.1 preservato`, `24.2 modificato`. `comparisons_run: 4` **non** rispetta il limite `⌈log₂ 4⌉ = 2` sul totale; lo rispettano i soli due punti medi, perché la CLI verifica anche entrambi gli estremi. In questa serie non ha risparmiato confronti rispetto a provare tutti i candidati. La ricerca presuppone monotonicità nell'ordine fornito. Il riepilogo `brief` mostra `Cells: 0 total`, perché il bisect non ha una matrice propria: il conteggio pertinente è `Comparisons: 4/4`, confermato dal JSON.

Controllo verde: la suite ordinaria offline di Build (`pytest -m 'not network and not isolated'`, con i plugin di test e `virtualenv`/`uv` nei venv) ha dato **120 pass, 3 skip, 73 deselezionati, exit 0** per ciascuno dei quattro pin. Tempi di parete nell'ordine `24.0`, `24.1`, `24.2`, `25.0`: `55,50`, `55,70`, `55,46`, `51,68 s`. Anche la selezione mirata `tests/test_projectbuilder.py::test_check_dependency`, `tests/test_projectbuilder.py::test_check_dependencies` e `tests/test_main_helpers.py` ha dato **19 pass, exit 0** per pin. Non è la CI completa, né prova che Build usi quel ramo di prerelease.

### Capacità host e conclusioni

`doctor --json` (exit `0`): disponibili CPython `3.14.10`, pip `26.3`, Node `24.22.3`, npm `12.2.3`, Git `2.53.0`, `ssh-keygen` e `bwrap`. Per `bwrap` il campo `version` di `doctor` è `null`; `bwrap --version` ha restituito `0.11.1` e una prova diretta di creazione del namespace di rete è uscita con `0`. CPython `3.12.7` e `3.10.17` non erano installati all'inizio: sono stati aggiunti soltanto nell'area isolata del replay.

**Ora dimostrato:** riproduzione npm con nodi annidati, GET ASGI in memoria con isolamento OS, diagnosi ABI prima del setup delle dipendenze, overlay su commit puliti, scansione utile al replay Requests e individuazione automatica della soglia semantica. **Resta aperto:** selezione di un interprete storico sotto il minimo della CLI, fragilità rispetto alla fase di import, copertura e scelta a posteriori dell'oracolo, e un pilot esterno in modalità shadow su PR vive. Per misurare valore aggiunto rispetto alla CI servono proprietà definite prima del risultato del bump e confronto con la suite effettiva della PR, registrando anche falsi allarmi e casi non verificati. Non c'è evidenza per autorizzare merge, upgrade o rimozioni.

---

## Studio originale (v1)

**Verdetto.** Keelpin ha segnalato due regressioni riprodotte, Typer e Starlette, ma in entrambi i casi un test upstream mirato, già presente nel commit, aveva evidenza sufficiente per fermare l'upgrade. Su Requests ha distinto una rimozione incompatibile con urllib3 1.x da una compatibile nella matrice limitata a 2.5.0. Su cliui e Jinja la comparazione non è arrivata a eseguire le fixture; riproduzioni esterne hanno comunque osservato i difetti. Il controllo negativo su Typer è rimasto verde pur usando lo stesso candidato difettoso: proteggeva l'esecuzione di un comando, non `--help`.

| Repo | Ecosistema | Commit storico | Bump reale | Suite ordinaria (selezione upstream eseguita) | Esito `keelpin` | Avrebbe prevenuto? | Condizione / limite |
|---|---|---|---|---|---|---|---|
| [fastapi/typer](https://github.com/fastapi/typer) | PyPI | [`38d1873c80571fb07b5597a7a443086085bdbc27`](https://github.com/fastapi/typer/commit/38d1873c80571fb07b5597a7a443086085bdbc27) (`0.15.3`) | Click `8.1.8 → 8.2.0` | Test Rich: 2 passano → 2 falliscono | `modificato` (2); solo dispatch `preservato` (0) | Sì, se il gate include `--help`; no con il solo dispatch | Nessun guadagno dimostrato rispetto ai test Rich eseguiti |
| [encode/starlette](https://github.com/encode/starlette) | PyPI | [`be4f3e110ed1172ec9cb47a6209bd899a0d3a604`](https://github.com/encode/starlette/commit/be4f3e110ed1172ec9cb47a6209bd899a0d3a604) (`0.36.3`) | HTTPX `0.27.2 → 0.28.0` | Test `TestClient`: deprecazione trattata come errore → `TypeError` | `modificato` (2) sul costruttore | Sì, se il gate prova il costruttore; non prima del segnale già dato dai test | Il replay `GET` in-process è `non verificato` |
| [yargs/cliui](https://github.com/yargs/cliui) | npm | [`a214f7eedf23feba70519ec7d389baa9dc40682b`](https://github.com/yargs/cliui/commit/a214f7eedf23feba70519ec7d389baa9dc40682b) (commit di pubblicazione `8.0.1`) | `string-width` `4.2.3 → 5.1.2` alla radice | Mocha CJS: 26 passano → 6 passano, 20 falliscono | `non verificato` (1) | No: nessuna diagnosi comportamentale | Il grafo annidato richiesto non è rappresentabile con i pin provati |
| [psf/requests](https://github.com/psf/requests) | PyPI | [`b25c87d7cb8d6a18a37fa12442b5f883f9e41741`](https://github.com/psf/requests/commit/b25c87d7cb8d6a18a37fa12442b5f883f9e41741) (`v2.32.5`) | urllib3 `1.26.20` e `2.5.0`, matrice di rimozione | Test lunghezza ASCII: passa con e senza patch su entrambe | Matrice completa `modificato` (2); solo `2.5.0` `preservato` (0) | Sì, bloccherebbe questa rimozione mentre resta supportata 1.x | Non è approvazione della rimozione né attestazione su tutta 2.x |
| [pallets/jinja](https://github.com/pallets/jinja) | PyPI | [`cf215390d4a4d6f0a4de27e2687eed176878f13d`](https://github.com/pallets/jinja/commit/cf215390d4a4d6f0a4de27e2687eed176878f13d) (`2.11.3`) | MarkupSafe `2.0.1 → 2.1.0` | Test API su CPython 3.10: passa → `ImportError` in raccolta | `non verificato` (1) su CPython 3.14 | No: nessuna diagnosi comportamentale con i wheel provati su 3.14 | I wheel storici sono `cp310`; il replay indipendente su 3.10 riproduce il difetto |

## Metodo

Replay del 10 dicembre 2026, Keelpin `28dd31455a887fa7fe717727215c4d7f0e93addc`, Linux x86-64. Quattro incidenti documentati più un workaround reale, scelti intenzionalmente anche per stressare l'installazione e l'oracolo; cinque casi non sono un campione rappresentativo. I bump sono sostituzioni di artefatti rilasciati, non necessariamente commit di bump dei maintainer. I confronti usano lo stesso consumer per entrambi i pin, con due ripetizioni per fixture dove il setup lo consente. Ai checkout GitHub non sono state modificate righe tracciate: sono state aggiunte fixture non tracciate in `.tm/`. Keelpin ha quindi identificato lo snapshot effettivo come `directory_tree`, non come `git_commit`; il commit in tabella identifica il sorgente storico, non contiene l'oracolo scritto a posteriori.

Runtime: CPython `3.14.10` / pip `26.3` per Typer, Requests e il confronto Jinja; CPython `3.12.7` / pip `24.1.2` per il replay finale di Starlette; Node `24.22.3` / npm `12.2.3` per cliui. Il controllo esterno Jinja usa CPython `3.10.17`. I tempi in secondi sono misure di parete da prima dell'avvio del processo a dopo la sua uscita, comprendono il setup ma non i download, e non sono benchmark: più run sono partiti in parallelo e senza `--cache-dir`. I test ordinari riportati sono selezioni, non suite complete né ricostruzioni della CI dell'epoca. I report principali, più i controlli dispatch Typer, GET Starlette, stesso pin cliui e matrice moderna Requests, sono stati riletti con `keelpin verify --repo … --find-links … --report … --lock … --json`: 9 verifiche, exit `0`, zero errori. La verifica non trasforma `non verificato` in un esito comportamentale.

## A. Typer — l'oracolo fa la differenza

La [segnalazione #1215](https://github.com/fastapi/typer/discussions/1215) riporta Typer `0.15.3` con Click `8.2.0` e il nuovo argomento obbligatorio `ctx` di `Parameter.make_metavar`. Il manifest storico ammetteva `click >= 8.0.0`. Il test upstream `tests/test_rich_utils.py` su `8.1.8` ha dato **2 pass, exit 0, 1,164797 s**; su `8.2.0`, **2 fail, exit 1, 0,990663 s**, incluso il `TypeError` corrispondente. Non è un difetto che quei test si siano lasciati sfuggire.

Con `draft typer typer python click pyproject.toml help_rich.py 8.1.8 8.2.0` e `cmp typer typer 8.1.8 8.2.0` (comandi completi sotto), il lock con il grafo Rich ha dato **exit 2, 4,654881 s**, `observation_changed`:

```text
base.observed      = {"exception":null,"exit_code":0,"has_option":true}
candidate.observed = {"exception":"TypeError: Parameter.make_metavar() missing 1 required positional argument: 'ctx'","exit_code":1,"has_option":false}
```

Il primo lock generato (solo Click, prima di aggiungere `base_artifacts`) ha dato gli **stessi** valori, exit `2`, `4,156127 s`: in questo input l'assenza del grafo Rich non ha nascosto il difetto, ma quel run non riproduce l'installazione con Rich. Il replay con `cmp typer typer 8.1.8 8.2.0 --snapshot-ref HEAD` non vede la fixture non tracciata: `fixture_missing`, `null → null`, exit `1`, `2,826628 s`.

**Controllo negativo.** `draft typer-smoke typer python click pyproject.toml dispatch.py 8.1.8 8.2.0` e `cmp typer-smoke typer 8.1.8 8.2.0`, con gli stessi `base_artifacts`, danno `{"exit_code":0,"stdout":"Hello Ada\n"}` su entrambi i lati: **exit 0, 5,382337 s**. Un gate su questa sola proprietà non avrebbe impedito il difetto. Il controllo `--help` era ragionevole anche prima dell'incidente, come dimostrano i test già presenti; la scelta di catturare proprio `make_metavar` nello studio beneficia invece del senno di poi.

## B. Starlette — il costruttore è osservabile, il GET no

La [discussione #2770](https://github.com/Kludex/starlette/discussions/2770) documenta il guasto di `TestClient` con Starlette `0.36.3` e HTTPX `0.28.0`. Il consumer passa ancora `app=self.app` a `httpx.Client`; il [fix upstream #2526](https://github.com/Kludex/starlette/pull/2526) lo toglie dopo il tag e **prima** della pubblicazione di HTTPX `0.28.0`. Non è un'asserzione che la versione corrente di Starlette fosse incompatibile con il bump. Il test esistente `tests/test_testclient.py::test_testclient_headers_behavior` con i filtri di warning upstream dà **exit 1, 1,431121 s** sulla base (`DeprecationWarning` per `app`) e **exit 1, 1,373589 s** sul candidato (`TypeError` per `app`). Con `-W ignore::DeprecationWarning`, la base passa (**exit 0, 1,057124 s**) e il candidato fallisce ancora (**exit 1, 1,089545 s**). La prima uscita segnala il preavviso, non la stessa regressione.

`draft starlette starlette python httpx pyproject.toml testclient_probe.py 0.27.2 0.28.0` e `cmp starlette starlette 0.27.2 0.28.0` su CPython `3.12.7` danno **exit 2, 7,887153 s**, `observation_changed`:

```text
base.observed      = {"user_agent":"testclient"}
candidate.observed = {"error":"TypeError: Client.__init__() got an unexpected keyword argument 'app'"}
```

- Su CPython `3.14.10` il primo tentativo sul costruttore ha dato exit `1`, `6,037377 s`, `null → null`, con `AttributeError: 'typing.Union' object has no attribute '__module__' and no __dict__ for setting new attributes` nel lato base. La configurazione non era una baseline eseguibile; quei dati non misurano il bump HTTPX.
- `draft starlette-get starlette python httpx pyproject.toml inprocess_get.py 0.27.2 0.28.0` e `cmp starlette-get starlette 0.27.2 0.28.0` su `3.12.7`: `network_blocked` sulla base, `null → null`, **exit 1, 7,963874 s**. Il runner ha impedito l'operazione nonostante l'endpoint ASGI in memoria. Questa misura non prova un'incompatibilità sulla rete.
- **Senno di poi:** isolare il costruttore elimina l'attrito del runner, ma non è evidenza di aver previsto l'input. La deprecazione e il test upstream offrivano già un controllo.

## C. cliui — il bump forzato non entra nel grafo piatto

Il [`gitHead` del tarball `cliui@8.0.1`](https://registry.npmjs.org/cliui/8.0.1) corrisponde al checkout, e il `build/index.cjs` tracciato coincide con quello distribuito, a meno dei terminatori di riga. L'[issue #150](https://github.com/yargs/cliui/issues/150) mostra CommonJS che risolve `string-width` ESM in un albero con hoisting. `5.1.2` è **fuori** da `^4.2.0` nel manifest; non è il risultato atteso di una normale risoluzione SemVer del consumer. Si è forzato un albero con tale forma, non ricostruito parola per parola il lockfile del segnalante.

`draft cliui cliui node string-width package.json render.mjs 4.2.3 5.1.2` e `cmp cliui cliui 4.2.3 5.1.2` danno **exit 1, 3,699963 s**, `env_setup_failed`: `base.observed=null`, `candidate.observed=null`. Il candidato dà `ENOTCACHED` tentando di risolvere `string-width` offline per un ramo transitivo; la base viene saltata per fallimento del peer. `cmp cliui cliui 4.2.3 4.2.3` dà invece `{"rendered":"hello     world"}` su entrambi, **exit 0, 3,049952 s**. Aggiungere i due pacchetti annidati al lock candidato (vedi sotto) e riprovare il bump con quel lock dà **exit 3, 0,267578 s**, nessun report: il validatore rifiuta il duplicato del target `string-width` e il secondo pin di `strip-ansi` nello stesso ambiente.

Controllo indipendente con tarball intatti estratti nelle due gerarchie descritte sotto. `node "$TOOLS/mocha/bin/mocha.js" ./test/cliui.cjs`: **26 pass, exit 0, 0,590517 s → 6 pass e 20 fail, exit 20, 0,428623 s**. La fixture Node lanciata direttamente, senza Keelpin, dà `{"rendered":"hello     world"}` → `{"exception":"TypeError","code":null,"message":"mixin.stringWidth is not a function"}` (exit `0 → 0`, perché cattura l'eccezione; `0,079767 → 0,131763 s`). Ripetendo il comando con `--no-require-module`, la base dà lo stesso rendering e il candidato `exception="Error"`, `code="ERR_REQUIRE_ESM"`, messaggio `require() of ES Module … not supported` (percorsi locali omessi; exit `0 → 0`, `0,098036 → 0,119110 s`). Questo controllo riesercita il sintomo riportato, non attribuisce a Node 24 le condizioni storiche di Yarn. Anche con il vantaggio di conoscere l'errore esatto, il lock nativo provato non ha osservato il comportamento candidato.

## D. Requests — rimozione da respingere finché si supporta urllib3 1.x

La [PR #6589](https://github.com/psf/requests/pull/6589) aggiunge il conteggio dei byte UTF-8 per urllib3 2.x e conserva la logica precedente per 1.x. Nel checkout `setup.py` ammette `urllib3>=1.21.1,<3`. La fixture prepara un `POST` con la stringa `é`, senza inviarlo: osserva `PreparedRequest.headers["Content-Length"]`. Il selettore applica soltanto in scratch una patch che toglie il controllo `not is_urllib3_1` da `super_len`, lasciando la codifica UTF-8 per tutte le stringhe. L'oracolo confronta con/senza workaround **nella stessa versione**, non confronta 1.x con 2.x.

`draft requests requests python urllib3 setup.py content_length.py 1.26.20 2.5.0`, quindi `del --supported-version 1.26.20 --supported-version 2.5.0`: **exit 2, 6,672738 s**, `removable_on_tested_matrix=false`. `del --supported-version 2.5.0`: **exit 0, 3,890765 s**, `removable_on_tested_matrix=true`. Osservazioni esatte:

| Versione | Con workaround (`observed`) | Senza workaround (`observed`) | Cella |
|---|---|---|---|
| `1.26.20` | `{"content_length":"1"}` | `{"content_length":"2"}` | `modificato` |
| `2.5.0` | `{"content_length":"2"}` | `{"content_length":"2"}` | `preservato` in entrambi i run |

Il test upstream `tests/test_utils.py::TestSuperLen::test_string` verifica `"Test"`: passa (exit `0`) su entrambe le versioni prima della patch (`1,268398` e `0,914181 s`) e dopo (`1,520996` e `1,061958 s`). Solo questa selezione ha mancato il problema; non è un esito dell'intera suite. La caratteristica multibyte è ricavata a posteriori dalla motivazione della patch, non è una scoperta di Keelpin. Il risultato moderno vale per un solo input su `2.5.0`, non autorizza la rimozione e non implica che Requests abbia cessato il supporto 1.x.

## E. Jinja — wheel autentici, ABI sbagliata per il runner

Le issue [#1587](https://github.com/pallets/jinja/issues/1587) e [#1605](https://github.com/pallets/jinja/issues/1605) documentano che Jinja `2.11.3` importa `soft_unicode`, eliminato in MarkupSafe `2.1.0`, e che il requisito `MarkupSafe>=0.23` lascia passare l'upgrade minor. Il download binario nativo su CPython 3.14 non ha trovato distribuzioni corrispondenti per entrambi i pin; il download esplicito per CPython 3.10 ha invece prodotto i wheel ufficiali dell'inventario.

`draft jinja jinja python MarkupSafe setup.py render.py 2.0.1 2.1.0` e `cmp jinja jinja 2.0.1 2.1.0` su `3.14.10`: **exit 1, 3,216304 s**, `env_setup_failed`, `base.observed=null`, `candidate.observed=null`. I digest erano verificati, ma pip non poteva installare i wheel `cp310`. Su `3.10.17` la **stessa** fixture, chiamata direttamente senza Keelpin, ha restituito `{"rendered":"&lt;x&gt;"}` → `{"import_error":"markupsafe","missing_soft_unicode":true}` (exit `0 → 0`, `0,162656 → 0,169547 s`; l'errore di import viene catturato). Il minor era quindi riproducibile nel runtime compatibile, non dimostrato dal `compare`. L'oracolo è mirato all'incidente; perfino un semplice smoke di import sarebbe utile, ma non è stato eseguito da Keelpin in questo setup.

Anche il test originale `tests/test_api.py::TestExtendedAPI::test_env_autoescape` su `3.10.17` con pytest `7.4.4` passa sulla base (**exit 0, 0,941693 s**) e non viene raccolto sul candidato (**exit 4, 0,547463 s**, `ImportError: cannot import name 'soft_unicode' from 'markupsafe'`). Il controllo con pytest `9.0.2` non era una baseline valida (hook di raccolta obsoleto).

## Cosa ha scoperto il Time Machine su Keelpin (gap reali emersi sul campo)

1. **Fedeltà del grafo, non solo dei pin.** `draft-lock` ha emesso un lock senza le dipendenze condivise che abbiamo aggiunto manualmente per Typer, Starlette e Requests. Su cliui il `compare` è arrivato a `ENOTCACHED`, e dichiarare i duplicati nel lock è stato rifiutato. Prossima iterazione: importare in anteprima una chiusura pip con hash e un lock npm che preservi percorso e identità dei nodi; mostrare prima del run i nodi in conflitto con l'albero ammesso.
2. **Interprete e tag ABI vanno verificati prima del replay.** Jinja è fallito al setup con hash corretto, mentre Starlette necessitava del replay con Python 3.12 per avere una baseline eseguibile. Prossima iterazione: controllo preliminare dei tag di piattaforma/interprete e diagnosi “digest corretto, wheel incompatibile”; indicare il runtime provato e quello richiesto, senza accettare sdist non verificati.
3. **Snapshot e layout contano.** `--snapshot-ref HEAD` ha escluso la fixture Typer del replay; Requests e Jinja hanno usato il `src/` del checkout con una ricerca esplicita, senza installare il consumer. Prossima iterazione: overlay di fixture esterne con manifest e digest propri, separati dal commit sorgente; documentare il pattern `src/` e dichiarare quando il package consumer installato non è stato provato.
4. **L'offline può negare anche un test in-process.** Il GET Starlette è `network_blocked`, pur essendo diretto all'ASGI in memoria. Prossima iterazione: distinguere in diagnostica il trasporto locale dal tentativo di egress; aggiungere un controllo dedicato alle primitive di event loop senza autorizzare rete esterna.
5. **Far vedere che cosa non è coperto.** Un primo `equal_observation` con un dict nudo ha prodotto `fixture_execution_error` (Typer con grafo Rich, exit `1`, `5,008759 s`); dopo l'aggiunta dell'envelope il controllo dispatch era valido ma insufficiente. Prossima iterazione: esempio dell'envelope nel draft e prova rapida del contratto fixture, poi review separata della copertura di dispatch, help e altre superfici. `tested_cases` non è una garanzia sugli input sconosciuti.

## Riproduzione

Usare una cartella di lavoro isolata `$WORK`, esterna al checkout di Keelpin; `$KP` indica la radice di Keelpin. Creare `$WORK/repos`, `$WORK/wheels`, `$WORK/results` e `$WORK/runner`; fare checkout shallow dei commit in tabella nei cinque `repos/<nome>` (`git clone --depth 1 --branch <tag> <url>` per i tag, `git fetch --depth 1 origin <sha>` e checkout detached per il commit di pubblicazione cliui). Verificare `git rev-parse HEAD`. Salvare le fixture sotto `.tm/` nei cloni, senza alterare i sorgenti tracciati. Usare `$WORK/runner` come `TMPDIR` e le versioni di `python3` sopra specificate nel `PATH`.

Per ogni pin PyPI non nativo usare `python3 -m pip --disable-pip-version-check --no-cache-dir download --only-binary=:all: --no-deps --index-url https://pypi.org/simple --dest "$WORK/wheels/$repo" 'nome==versione'`; per i wheel MarkupSafe aggiungere `--platform manylinux2014_x86_64 --python-version 310 --implementation cp --abi cp310`. Per `charset-normalizer` selezionare `--platform any` per ottenere il wheel puro indicato. Per npm, da `wheels/cliui`, usare `npm pack --ignore-scripts --silent --registry https://registry.npmjs.org nome@versione`; controllare i digest prima di procedere. Questi sono i comandi Keelpin usati nei casi, con i parametri riportati esplicitamente sopra e i percorsi sostituiti da variabili:

```sh
draft() {
  python3 -B "$KP/scripts/keelpin.py" draft-lock \
    --repo "$WORK/repos/$2" --find-links "$WORK/wheels/$2" \
    --ecosystem "$3" --dependency "$4" --manifest "$5" \
    --version "$7" --version "$8" --fixture ".tm/$6" \
    --mode equal_observation --out "$WORK/results/$1/behavior.lock.json" --force
}
cmp() {
  run=$1 repo=$2 base=$3 candidate=$4
  shift 4
  python3 -B "$KP/scripts/keelpin.py" compare \
    --repo "$WORK/repos/$repo" --find-links "$WORK/wheels/$repo" \
    --lock "$WORK/results/$run/behavior.lock.json" \
    --base-version "$base" --candidate-version "$candidate" --repeats 2 --json "$@"
}
del() {
  python3 -B "$KP/scripts/keelpin.py" delete-check \
    --repo "$WORK/repos/requests" --find-links "$WORK/wheels/requests" \
    --lock "$WORK/results/requests/behavior.lock.json" --repeats 2 --json "$@"
}
```

Le sette bozze finali sono uscite tutte con `0`: Typer `0,311779 s`, Typer dispatch `0,379840 s`, Starlette `0,299892 s`, Starlette GET `0,370766 s`, cliui `0,329183 s`, Requests `0,315185 s`, Jinja `0,395014 s`. Creare `results/<run>` prima del `draft`. Prima dei run principali:

- Per Typer (due lock), Starlette (due lock) e Requests, aggiungere a `environments[0].base_artifacts` tutti i wheel nella rispettiva categoria dell'inventario **eccetto i due target**. Ogni voce contiene `name`, `version`, `filename`, `sha256` con prefisso `sha256:`. Il controllo solo Click precede questa aggiunta. Per Jinja non aggiungere wheel.
- Per cliui, aggiungere a ciascun `pinned_versions[].dependencies` le stesse quattro voci: `wrap-ansi@7.0.0`, `ansi-styles@4.3.0`, `color-convert@2.0.1`, `color-name@1.1.4`; per `4.2.3` aggiungere `strip-ansi@6.0.1`, `ansi-regex@5.0.1`, `emoji-regex@8.0.0`, `is-fullwidth-code-point@3.0.0`; per `5.1.2` aggiungere `strip-ansi@7.1.0`, `ansi-regex@6.1.0`, `emoji-regex@9.2.2`, `eastasianwidth@0.2.0`. Usare lo stesso formato dei wheel più `environment: "node20-any"`. Nel tentativo invalido aggiungere anche `string-width@4.2.3` e `strip-ansi@6.0.1` ai pin del candidato; nel comando `cmp` sostituire solo il file indicato da `--lock` con `nested-attempt.lock.json`.
- Per Requests, generare `.tm/always-utf8.patch` con diff unificato (`a/src/requests/utils.py` → `b/src/requests/utils.py`), sostituendo la singola condizione `if not is_urllib3_1 and isinstance(o, str):` con `if isinstance(o, str):`. Usare `difflib.unified_diff` su righe con terminatori originali, non riscrivere il file sorgente. Dichiarare in `workarounds` una voce con `id: "urllib3-1-latin1"`, `code_ref: "src/requests/utils.py:140"`, `protected_properties: ["content_length"]`, `selectors: {"kind":"patch","without_patch_path":".tm/always-utf8.patch","without_patch_sha256":"sha256:7461805199f791effe1239bcc31509663dda3fa39dba7db7b1d97831c78e5bf3"}` (verificare il digest generato sui byte).

Per il confronto esterno Python, preparare un venv per pin dal runtime del caso, installare offline il target e la chiusura dell'inventario (`pip install --no-index --no-deps --no-cache-dir --find-links …`), più pytest `9.0.2` e dipendenze di test sotto (`7.4.4` per il replay finale di Jinja). Dalla radice del consumer eseguire `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 "$VENV/bin/python" -B -m pytest -q -o addopts= -p no:cacheprovider <selettore>` impostando `PYTHONPATH` alla radice del clone, oppure a `src/` per Requests e Jinja. Per il controllo dopo rimozione, applicare la stessa patch in un export separato di Requests e impostare `PYTHONPATH` a quel `src/`. Per la fixture Jinja indipendente usare `"$VENV/bin/python" -B -c "import json,runpy; print(json.dumps(runpy.run_path('.tm/render.py')['observe']({})))"`.

Per il confronto esterno Node usare due export del commit cliui con la medesima fixture. Estrarre ogni tgz con `tar -xzf "$ARCHIVE" --strip-components=1 -C "$DEST"`: nella base il grafo `4.2.3` sopra, tutto al primo livello di `node_modules`. Nel candidato mantenere quel grafo ma spostare `string-width@4.2.3` in `wrap-ansi/node_modules/`, mettere `string-width@5.1.2` ed `eastasianwidth@0.2.0` al primo livello, `strip-ansi@7.1.0` ed `emoji-regex@9.2.2` in `string-width/node_modules/`, e `ansi-regex@6.1.0` in `string-width/node_modules/strip-ansi/node_modules/`. Usare `NODE_PATH` verso `$TOOLS` con Mocha, Chai e Chalk installati (`npm install --ignore-scripts --no-audit --no-fund --save-exact mocha@10.8.2 chai@4.3.8 chalk@4.1.2` in un progetto separato). Oltre al test Mocha, eseguire da ciascun export:

```sh
node --input-type=module -e "import {observe} from './.tm/render.mjs'; console.log(JSON.stringify(observe()));"
node --no-require-module --input-type=module -e "import {observe} from './.tm/render.mjs'; console.log(JSON.stringify(observe()));"
```

### Fixture

Per ciascun file Python aggiungere, in fondo al blocco specifico, due righe vuote e l'entry point comune. `ok: True` dichiara che la fixture ha prodotto un'osservazione confrontabile; non significa che l'operazione consumer sia riuscita. Le eccezioni catturate sono parte del dato confrontato.

```python
def observe(inputs):
    return {"ok": True, "observed": probe(inputs)}
```

Typer `.tm/help_rich.py`:

```python
import typer
from typer.testing import CliRunner


def probe(_):
    app = typer.Typer()

    @app.command()
    def main(name: str = typer.Option("world", help="Name to greet")):
        typer.echo(f"Hello {name}")

    result = CliRunner().invoke(app, ["--help"], color=False)
    exc = result.exception
    return {"exit_code": result.exit_code, "has_option": "Name to greet" in result.stdout,
            "exception": None if exc is None else f"{type(exc).__name__}: {exc}"}
```

Per `.tm/dispatch.py` conservare lo stesso corpo fino alla definizione di `main` inclusa; sostituire da `result` in poi con:

```python
    result = CliRunner().invoke(app, ["--name", "Ada"], color=False)
    return {"exit_code": result.exit_code, "stdout": result.stdout}
```

Starlette `.tm/testclient_probe.py`:

```python
from starlette.applications import Starlette
from starlette.testclient import TestClient


def probe(_):
    try:
        client = TestClient(Starlette())
    except TypeError as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"user_agent": client.headers["user-agent"]}
```

Starlette `.tm/inprocess_get.py`:

```python
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient


async def home(_):
    return PlainTextResponse("ok")


def probe(_):
    app = Starlette(routes=[Route("/", home)])
    try:
        with TestClient(app) as client:
            response = client.get("/")
    except TypeError as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    return {"status": response.status_code, "body": response.text}
```

cliui `.tm/render.mjs` (completo):

```javascript
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
function probe() {
  try {
    const ui = require('../build/index.cjs')({ width: 20 });
    ui.div('hello', 'world');
    return { rendered: ui.toString() };
  } catch (error) {
    return { exception: error.name, code: error.code ?? null, message: error.message };
  }
}

export function observe() { return { ok: true, observed: probe() }; }
```

Requests `.tm/content_length.py`:

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def probe(_):
    from requests import Request

    request = Request("POST", "https://example.invalid/", data="é").prepare()
    return {"content_length": request.headers["Content-Length"]}
```

Jinja `.tm/render.py`:

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def probe(_):
    try:
        from jinja2 import Environment
    except ImportError as exc:
        return {"import_error": exc.name, "missing_soft_unicode": "soft_unicode" in str(exc)}
    return {"rendered": Environment(autoescape=True).from_string("{{value}}").render(value="<x>")}
```

### Inventario SHA-256

Per PyPI il digest locale è stato confrontato con `digests.sha256` del file nell'API JSON ufficiale. Per npm si riportano SHA-256 locali dopo confronto dell'integrità SHA-512 e di `shasum` con il registry. Gli artefatti marcati *test* non fanno parte dei lock Keelpin; per Mocha si elencano i tre pin diretti degli strumenti, non il loro albero di sviluppo.

| Gruppo | Artefatto | SHA-256 |
|---|---|---|
| Typer | `click-8.1.8-py3-none-any.whl` | `63c132bbbed01578a06712a2d1f497bb62d9c1c0d329b7903a866228027263b2` |
| Typer | `click-8.2.0-py3-none-any.whl` | `6b303f0b2aa85f1cb4e5303078fadcbcd4e476f114fab9b5007005711839325c` |
| Typer | `markdown_it_py-3.0.0-py3-none-any.whl` | `355216845c60bd96232cd8d8c40e8f9765cc86f46880e43a8fd22dc1a1a8cab1` |
| Typer | `mdurl-0.1.2-py3-none-any.whl` | `84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8` |
| Typer | `pygments-2.19.1-py3-none-any.whl` | `9ea1544ad55cecf4b8242fab6dd35a93bbce657034b0611ee383099054ab6d8c` |
| Typer | `rich-13.9.4-py3-none-any.whl` | `6049d5e6ec054bf2779ab3358186963bac2ea89175919d699e378b99738c2a90` |
| Typer | `shellingham-1.5.4-py2.py3-none-any.whl` | `7ecfff8f2fd72616f7481040475a65b2bf8af90a56c89140852d1120324e8686` |
| Typer | `typing_extensions-4.13.2-py3-none-any.whl` | `a439e7c04b49fec3e5d3e2beaa21755cadbbdc391694e28ccdd36ca4a1408f8c` |
| Starlette | `anyio-4.6.2.post1-py3-none-any.whl` | `6d170c36fba3bdd840c73d3868c1e777e33676a69c3a72cf0a0d5d6d8009b61d` |
| Starlette | `certifi-2024.8.30-py3-none-any.whl` | `922820b53db7a7257ffbda3f597266d435245903d80737e34f8a45ff3e3230d8` |
| Starlette | `h11-0.14.0-py3-none-any.whl` | `e3fe4ac4b851c468cc8363d500db52c2ead036020723024a109d37346efaa761` |
| Starlette | `httpcore-1.0.7-py3-none-any.whl` | `a3fff8f43dc260d5bd363d9f9cf1830fa3a458b332856f34282de498ed420edd` |
| Starlette | `httpx-0.27.2-py3-none-any.whl` | `7bb2708e112d8fdd7829cd4243970f0c223274051cb35ee80c03301ee29a3df0` |
| Starlette | `httpx-0.28.0-py3-none-any.whl` | `dc0b419a0cfeb6e8b34e85167c0da2671206f5095f1baa9663d23bcfd6b535fc` |
| Starlette, Requests | `idna-3.10-py3-none-any.whl` | `946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3` |
| Starlette | `sniffio-1.3.1-py3-none-any.whl` | `2f6da418d1f1e0fddd844478f41680e794e6051915791a034ff65e5f100525a2` |
| Requests | `certifi-2025.8.3-py3-none-any.whl` | `f6c12493cfb1b06ba2ff328595af9350c65d6644968e5d3a2ffd78699af217a5` |
| Requests | `charset_normalizer-3.4.3-py3-none-any.whl` | `ce571ab16d890d23b5c278547ba694193a45011ff86a9162a71307ed9f86759a` |
| Requests | `urllib3-1.26.20-py2.py3-none-any.whl` | `0ed14ccfbf1c30a9072c7ca157e4319b70d65f623e91e7b32fadb2853431016e` |
| Requests | `urllib3-2.5.0-py3-none-any.whl` | `e6b01673c0fa6a13e374b50871808eb3bf7046c4b125b216f6bf1cc604cff0dc` |
| Jinja | `MarkupSafe-2.0.1-cp310-cp310-manylinux_2_5_x86_64.manylinux1_x86_64.manylinux_2_12_x86_64.manylinux2010_x86_64.whl` | `168cd0a3642de83558a5153c8bd34f175a9a6e7f6dc6384b9655d2697312a646` |
| Jinja | `MarkupSafe-2.1.0-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` | `24c3be29abb6b34052fd26fc7a8e0a49b1ee9d282e3665e8ad09a0a68faee5b3` |
| cliui | `string-width-4.2.3.tgz` | `adbb4fb1b26e8069af99adff0079369c93f17cf887b91086691d671ddbd52934` |
| cliui | `string-width-5.1.2.tgz` | `410911a1bdcb8aa0825dce92f74bf749fc08ddaa95b9be7dcbe795436014f437` |
| cliui | `ansi-regex-5.0.1.tgz` | `0e0eadcdaada805db5d85b53ad5cdca0760b996ee199ec9658e7b34aa6c8e0d9` |
| cliui | `ansi-regex-6.1.0.tgz` | `046f6fe17602b686aa522de193d6046a75e557933365ba51e3e3d8e1fa694f3c` |
| cliui | `ansi-styles-4.3.0.tgz` | `2c539a46d85ab6033183997434d2d9a5ca2ceefc12b4db9022f564784cd7987f` |
| cliui | `color-convert-2.0.1.tgz` | `920fa43538c019a085dbbf04cb6f72cc337624e5f5217519f0e7b2ef784e7ce1` |
| cliui | `color-name-1.1.4.tgz` | `507b7c4461e8eb941355af9a59e9a7e02cd0e7c6176b48d1809766344f3f1708` |
| cliui | `eastasianwidth-0.2.0.tgz` | `eccfa12bbda71f9f8e09de7ad1a4e554369a6b4d43d7f86085e85055a8694c27` |
| cliui | `emoji-regex-8.0.0.tgz` | `b5ccd9fbfb08098eefbeb6b6b4b40db6db3acf9243e327e039925aa8661cb107` |
| cliui | `emoji-regex-9.2.2.tgz` | `1dc78dfa80b23abd0ca36501eaa3241ce1440c2478b2a9da20718a26bc67ae7e` |
| cliui | `is-fullwidth-code-point-3.0.0.tgz` | `6f415dae5dc6070f1b42daee6165eab941a97101982305facc8bafdaf300bc4a` |
| cliui | `strip-ansi-6.0.1.tgz` | `9bdb75d0bff49f156dd8c3bcb0e06b3fa96c3d88ddd4c342a4345866a40c08ca` |
| cliui | `strip-ansi-7.1.0.tgz` | `94c4a3094690558b1b06f5451bc380196d2d684b2895376335421c157ab39371` |
| cliui | `wrap-ansi-7.0.0.tgz` | `0795b3510bd2e938f6a415396de3d4f58fd76ef1f8249a07196444eaf85ca42f` |
| cliui, riscontro di pubblicazione | `cliui-8.0.1.tgz` | `defad1e25e8a349ea9cdd1066abf5e1e762f7f909de72bdca67bb35f77468c8d` |
| test Python, comuni | `iniconfig-2.1.0-py3-none-any.whl` | `9deba5723312380e77435581c6bf4935c94cbfab9b1ed33ef8d238ea168eb760` |
| test Python, comuni | `packaging-25.0-py3-none-any.whl` | `29572ef2b1f17581046b3a2227d5c611fb25ec70ca1ba8554b24b0e69331a484` |
| test Python, comuni | `pluggy-1.6.0-py3-none-any.whl` | `e920276dd6813095e9377c0bc5566d94c932c33b27a3e3945d8389c374dd4746` |
| test Python, comuni | `pygments-2.19.1-py3-none-any.whl` | `9ea1544ad55cecf4b8242fab6dd35a93bbce657034b0611ee383099054ab6d8c` |
| test Python, comuni | `pytest-9.0.2-py3-none-any.whl` | `711ffd45bf766d5264d487b917733b453d917afd2b0ad65223959f59089f875b` |
| test Jinja | `pytest-7.4.4-py3-none-any.whl` | `b090cdf5ed60bf4c45261be03239c2c1c22df034fbffe691abe93cd80cea01d8` |
| test Jinja | `exceptiongroup-1.2.2-py3-none-any.whl` | `3111b9d131c238bec2f8f516e123e14ba243563fb135d3fe885990585aa7795b` |
| test Jinja | `tomli-2.2.1-py3-none-any.whl` | `cb55c73c5f4408779d0cf3eef9f762b9c9f147a77de7b258bef0a5628adc85cc` |
| test Starlette | `attrs-24.2.0-py3-none-any.whl` | `81921eb96de3191c8258c199618104dd27ac608d9366f5e35d011eae1867ede2` |
| test Starlette | `outcome-1.3.0.post0-py2.py3-none-any.whl` | `e771c5ce06d1415e356078d3bdd68523f284b4ce5419828922b6871e65eda82b` |
| test Starlette | `sortedcontainers-2.4.0-py2.py3-none-any.whl` | `a163dcaede0f1c021485e957a39245190e74249897e2ae4b2aa38595db237ee0` |
| test Starlette | `trio-0.27.0-py3-none-any.whl` | `68eabbcf8f457d925df62da780eff15ff5dc68fd6b367e2dde59f7aaf2a0b884` |
| test cliui | `chai-4.3.8.tgz` | `7aff661e774c8fa41bb28fa4f3488d23de0325ed05ae61c53cf0d4b872e18314` |
| test cliui | `chalk-4.1.2.tgz` | `e84c643aa53e87ace6c3d368b3cddda24a2d1434a06b6dfbdb628ad2107df90a` |
| test cliui | `mocha-10.8.2.tgz` | `59884ed98aaeaae5bb7ea50be87917e66a77237554106a5d467ce884e2e7293b` |
