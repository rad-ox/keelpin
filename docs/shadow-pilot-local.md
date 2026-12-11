# Keelpin — shadow test su tre repository locali

11 dicembre 2026 · Keelpin `cebfbd9` · Linux x86-64. Tre checkout reali, nessuna modifica a sorgenti o lock nativi. Le fixture importano codice del consumer dallo snapshot Git; non si limitano a importare la dipendenza. Tutti i verdetti valgono per i soli casi provati (`tested_cases`), con `owner_decision: null` e `action_authority: "none"`.

| Repo (HEAD) | Ecosistema | Scan workarounds (TP/FP) | Operazione eseguita | Esito e tempo, `brief` | Attriti reali |
|---|---|---|---|---|---|
| `engcode-harness` (`26d4bfa`) | Node/npm, SDK TypeScript | 0 candidati (0/0), 1,189121003 s | `draft-lock --auto` e `--from-native-lock`; `compare` | `preservato`, exit 0, 6,352935219 s | Replay storico: la versione già bloccata è il candidato. Il lock nativo non ha altri nodi da importare. |
| `drift-showcase-httpx` (`8bebf99`) | Python/pip | 15 candidati (4/11), 2,268554567 s | `draft-lock`; `compare`; `delete-check` | `preservato`, exit 0, 4,755739044 s; rimozione `modificato`, exit 2, 5,206640147 s | Nessun lock nativo riconosciuto; quattro wheel di contorno dichiarati a mano; audit e patch manuali. |
| `express-typescript-boilerplate` (`1772701`) | Node; checkout Yarn, runner npm | 0 candidati (0/0), 0,711755011 s | `draft-lock`; `compare` | `preservato`, exit 0, 4,061748876 s | `yarn.lock` v1 non importabile; fixture `.mjs` e compilazione TypeScript in memoria. |

## Esecuzione e controlli

`$REPO` indica la radice del checkout, `$WORK` un'area di lavoro dedicata esterna ai tre checkout. `$ID` vale `engcode`, `httpx` o `express`; i prefissi dei file sono illustrati qui sotto. Per ogni invocazione della CLI, anche quando si è fermata con errore, il controllo `git status --porcelain --untracked-files=all` prima e dopo ha prodotto **zero byte** in tutti e tre i repo. `GIT_OPTIONAL_LOCKS=0` evita l'aggiornamento facoltativo dell'indice durante il controllo. Gli status non attestano da soli l'assenza di scritture su file ignorati; in esecuzione il checkout non era scrivibile dal sandbox, e gli ambienti, le copie Git, le patch e i report erano esterni.

```bash
export GIT_OPTIONAL_LOCKS=0 PYTHONDONTWRITEBYTECODE=1
export TMPDIR="$WORK/scratch"
keelpin() { ./scripts/keelpin "$@"; }
git -C "$REPO" status --porcelain --untracked-files=all
keelpin scan-workarounds --repo "$REPO" --max-candidates 10000 --json
keelpin doctor --json
git -C "$REPO" status --porcelain --untracked-files=all
```

Il limite più alto non ha troncato i risultati; nessun filtro per dipendenza o `--include-tests`. I tre scan sono usciti con `0`. `doctor` è uscito con `0` in tutti e tre i contesti (nell'ordine della tabella: 0,877161340 s; 0,704414508 s; 0,863515992 s): Python 3.14.10, pip 26.3, Node 24.22.3, npm 12.2.3, Git 2.53.0, `bwrap` e `ssh-keygen` disponibili. `doctor` non ha riportato un numero di versione per gli ultimi due. I quattro report finali confermano `bwrap_os_sandbox_unshare_net` e `blocked_os_network_namespace`, senza cache persistente.

```bash
inputs=(--repo "$REPO" --find-links "$WORK/artifacts/$ID"
        --fixtures-dir "$WORK/overlays/$ID")
draft=(draft-lock "${inputs[@]}" --ecosystem "$ECOSYSTEM" --manifest "$MANIFEST"
       --dependency "$DEP" --version "$BASE" --version "$NEXT"
       --fixture "$FIXTURE" --mode equal_observation)
keelpin "${draft[@]}" --auto
# Per engcode; per Express l'analogo con yarn.lock è stato rifiutato.
keelpin "${draft[@]}" --from-native-lock sdk/typescript/package-lock.json --strict-hydrate
# Senza lock supportato: redigere senza --auto, poi aggiungere base_artifacts al JSON esterno.
keelpin "${draft[@]}" > "$WORK/logs/$ID.draft.out"
compare=(compare "${inputs[@]}" --lock "$WORK/logs/$ID.lock.json"
         --base-version "$BASE" --candidate-version "$NEXT" --snapshot-ref HEAD --sandbox bwrap)
keelpin "${compare[@]}" --format brief > "$WORK/logs/$ID.brief.out"
keelpin "${compare[@]}" --json > "$WORK/logs/$ID.json.out"
keelpin verify "${inputs[@]}" --lock "$WORK/logs/$ID.lock.json" \
  --report "$WORK/logs/$ID.json.out" --json
```

Le durate sono tempi di parete della singola invocazione, esclusi download, audit manuale e controllo Git. `brief` e JSON sono **due esecuzioni** della stessa configurazione, non conversioni dello stesso file.

| Repo / operazione | `brief`: byte / exit / s | JSON: exit / s | `verify`: exit / s |
|---|---:|---:|---:|
| engcode · `compare` | 241 / 0 / 6,352935219 | 0 / 5,000074680 | 0 / 0,724245407 |
| HTTPX · `compare` | 236 / 0 / 4,755739044 | 0 / 4,989512850 | 0 / 0,893561517 |
| HTTPX · `delete-check` | 701 / 2 / 5,206640147 | 2 / 5,647234449 | 0 / 0,548628365 |
| Express · `compare` | 234 / 0 / 4,061748876 | 0 / 3,590809971 | 0 / 0,430464817 |

Tutti i `brief` restano sotto 1,5 KiB (1.536 byte); tutti i report finali riportano `completion_state: completed`. I quattro `verify` hanno restituito `ok: true` e `error_count: 0`: verificano i vincoli del report e i legami con gli input, non rieseguono la fixture.

## Artefatti verificati

Wheel ufficiali PyPI verificati contro il digest SHA-256 dei metadati della release. Tarball ufficiali npm verificati contro `dist.integrity` (SHA-512) e `dist.shasum` prima di calcolare il SHA-256 per Keelpin. Il tarball `lossless-json` 4.3.4 coincide anche con l'integrità SHA-512 del lock npm; `dotenv` 6.0.0 e TypeScript 3.6.3 con quella del lock Yarn. Tutti i file usati sono stati ricontrollati offline con `sha256sum --check SHA256SUMS` dalla loro directory e poi usati da `--find-links`.

| Artefatto base → candidato | SHA-256 base | SHA-256 candidato |
|---|---|---|
| `lossless-json` 4.3.3 → 4.3.4 (`.tgz`) | `89652330e5ef627ada0d428c509a257f775a0685e5a7019714b6a4be943d032c` | `fbd483fdbb243aae96fd8e3a47ca6efa060ca67ec9aa5595d99a4ce25203805c` |
| `httpcore` 1.0.8 → 1.0.9 (`py3-none-any.whl`) | `5254cf149bcb5f75e9d1b2b9f729ea4a4b883d1ad7379fc632b727cec23674be` | `2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55` |
| `dotenv` 6.0.0 → 6.1.0 (`.tgz`) | `1e659d542389d6c2d506f7c850d3985e47b2b1cc82960cacb26644f52d716e30` | `f9d1247ff6f2d5d0ef6c42cc05856c708e0acd350478b24005e629cb75878b04` |

## Dettaglio dei checkout

### engcode-harness

- **Manifest e lock:** `sdk/typescript/package.json` e `sdk/typescript/package-lock.json` v3. `--auto` e il percorso esplicito con `--strict-hydrate` hanno dato exit 0 e bozze identiche byte per byte. Il solo nodo è il target, escluso dall'idratazione per poter cambiare il pin tra i due lati. Questo prova il riconoscimento del lock, non l'importazione di un grafo transitivo. Il manifest punta già a 4.3.4: 4.3.3 è una base di replay e il confronto non è un nuovo bump del checkout.
- **Prova consumer (`hbi-probe.mjs`):** importa `HbiClient` e `stringifyHbiJson` da `sdk/typescript/src/hbi-client.ts`, inietta un `fetch` in memoria ed esercita lettura e riscrittura di `18446744073709551615`. Entrambi i lati osservano `type: "bigint"`, `sequence: "18446744073709551615"` e `wire: "{\"sequence\":18446744073709551615}"` (`property_preserved`). Il test non contatta un server HBI.
- **Scan:** zero candidati, quindi precisione non definita, non prova dell'assenza di workaround. Status Git vuoto prima e dopo.

### drift-showcase-httpx

- **Manifest:** `pyproject.toml` dichiara `httpcore==1.*`; `requirements.txt` fissa soprattutto strumenti di sviluppo, non le dipendenze runtime. `--auto` si è astenuto con exit 3 (`no native lock found for the selected manifest`). La bozza ordinaria è uscita con 0; `base_artifacts` è stato completato a mano con wheel `anyio` 4.12.0, `certifi` 2025.11.12, `h11` 0.16.0 e `idna` 3.11.
- **Confronto (`http-probe.py`):** `httpx.Client` e `HTTPTransport` del checkout usano la vera pipeline `httpcore`, con backend TCP in memoria e una risposta HTTP/1.1 prefissata. Entrambi i lati osservano `{"body":"ok","http":"HTTP/1.1","status":200}` (`property_preserved`). Nessuna prova su proxy, TLS o rete reale.
- **Audit dei 15 candidati:** TP significa un ramo runtime che mantiene un comportamento utilizzabile in presenza di dipendenze alternative o in assenza di un'opzionale, non un'autorizzazione alla rimozione. Quattro TP: alternative Brotli (`httpx/_decoders.py:19,24`), disabilitazione del decoder Zstandard se assente (`:31`), passaggio ad `asyncio.Event` senza `sniffio` (`httpx/_transports/asgi.py:34`). Undici FP per questo perimetro: `h2` (`httpx/_client.py:678,1392`) e `socksio` (`httpx/_transports/default.py:189,333`) danno solo un errore esplicito se manca l'extra; sette segnalazioni in `tools/drift_bridge/` riguardano il caricamento di moduli locali, non la compatibilità delle dipendenze runtime di HTTPX. Precisione **4/15 = 26,7%** nella scansione non filtrata; richiamo non misurato.
- **Rimozione (`asgi-probe.py`):** una patch esterna, pin per digest nel lock, elimina solo la gestione dell'import facoltativo di `sniffio` in `is_running_trio`. `AsyncClient` e `ASGITransport` servono un GET in memoria su `asyncio` senza installare `sniffio`. Con il workaround, `{"body":"ok","status":200}` per entrambe le versioni di `httpcore`; senza, `ModuleNotFoundError: No module named 'sniffio'` su entrambe. Il JSON dà due celle `modificato`, motivo `candidate_raised_exception`, `removable_on_tested_matrix: false`. È un controllo della compatibilità senza `sniffio`, non una regressione del bump di `httpcore`. La patch è stata applicata solo alla copia di prova; status Git vuoto prima e dopo.

```bash
# Riutilizza inputs del caso HTTPX; il lock esterno lega fixture ASGI e patch.
lock="$WORK/logs/httpx.delete.lock.json"
delete=(delete-check "${inputs[@]}" --lock "$lock" --snapshot-ref HEAD --sandbox bwrap)
keelpin "${delete[@]}" --format brief > "$WORK/logs/httpx.delete-brief.out"
keelpin "${delete[@]}" --json > "$WORK/logs/httpx.delete-json.out"
keelpin verify "${inputs[@]}" --lock "$lock" --report "$WORK/logs/httpx.delete-json.out" --json
```

### express-typescript-boilerplate

- **Manifest e lock:** `package.json` e `yarn.lock` v1 fissano `dotenv` 6.0.0. `--auto` è uscito con 3 senza riconoscere il lock; `--from-native-lock yarn.lock` è uscito con 3 con un errore del parser JSON, non con una diagnosi esplicita di formato non supportato. La bozza senza idratazione è riuscita; TypeScript 3.6.3, versione del lock, è stato dichiarato a mano come artefatto di contorno.
- **Prova consumer (`env-probe.mjs`):** carica `src/env.ts` via hook CommonJS e `typescript.transpileModule` in memoria. Con `NODE_ENV=test` il codice reale legge il `.env.test` versionato; la fixture osserva solo due booleani, senza riportare valori di configurazione. Per entrambi i lati, `{"appPortMatches":true,"isTest":true}` (`property_preserved`). Non è un'installazione dell'intero grafo Yarn né una prova di avvio dell'applicazione.
- **Scan:** zero candidati, precisione non definita. La prima bozza con fixture `.cjs` è stata rifiutata (exit 3); la fixture `.mjs` può importare CommonJS via `createRequire`. Status Git vuoto prima e dopo.

## Giudizio

Pronto per uno **shadow test interno assistito**, su proprietà piccole, fixture affidabili e dipendenze riproducibili offline. Non ancora un percorso autonomo per qualunque checkout: senza lock supportato la chiusura è manuale; nei primi tentativi il validatore ha rifiutato i digest aggiunti senza prefisso `sha256:` (exit 3, nessun verdetto), poi corretti. Priorità: distinguere in anticipo lock assente da formato non supportato, rendere più semplice dichiarare la chiusura minima, e separare i veri fallback dagli errori espliciti e dagli import di strumenti locali. Nessun falso allarme comportamentale osservato nei confronti completati; nessuna conclusione su sicurezza, compatibilità generale o flussi non provati.

**Shadow test locale interno ≠ pilot esterno con almeno due team indipendenti.** Questo replay non verifica installazione autonoma, adozione o impatto sulle decisioni di team esterni e non chiude alcuna barriera di [PERIMETER_AND_ROADMAP.md §4](../PERIMETER_AND_ROADMAP.md#4-roadmap-a-slice--operativa-per-lukasz-radkiewicz).
