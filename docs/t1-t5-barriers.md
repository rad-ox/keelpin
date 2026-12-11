# Slice 3 — verifiche locali T1–T5

I cinque controlli sono indipendenti e non compensanti: un esito negativo non
può essere bilanciato da un altro positivo. La prova eseguibile è
[`evals/test_t1_t5_barriers.py`](../evals/test_t1_t5_barriers.py):

```sh
python3 -B -m unittest evals/test_t1_t5_barriers.py -v
```

| Barriera | Esito locale e prova |
|---|---|
| T1 — Standalone | `preservato` e `non verificato` per fixture mancante, sia Python/pip sia Node/npm, senza `.drift/`. Inventario e digest del checkout invariati. |
| T2 — Titolarità | Il manutentore del consumer possiede proprietà e decisione. Un bump attiva `keelpin.compare/1`, un dubbio sul fallback attiva `keelpin.delete-check/1`; entrambi usano `keelpin.lock/1` e mantengono `owner_decision: null`, `action_authority: "none"`. Nemmeno una bozza di rimozione autorizza modifiche. |
| T3 — Routing | Benchmark deterministico su prompt positivi, indiretti, negativi e composti: nessuna doppia assegnazione su intento singolo, passaggio esplicito per l'intento secondario. Legge il frontmatter presente di Keelpin, Countergreen, DRIFT, Assertide, Riskweir e Walden; per uno skill non disponibile usa una descrizione minima di riferimento. È un controllo statico, non una misura dell'attivazione di un modello in produzione. |
| T4 — Demo e distribuzione | [Python/pip](../examples/python-pip-upgrade/README.md) e [Node/npm](../examples/node-npm-upgrade/README.md) riproducono offline una patch che cambia l'osservazione e un controllo compatibile. `pyproject.toml` dichiara il comando `keelpin` e zero dipendenze Python a runtime. |
| T5 — Motore unico | I due adapter producono `keelpin.compare/1` con la stessa classificazione. Il verificatore nativo accetta i report coerenti e respinge un'osservazione alterata su entrambi; il validatore controlla il perimetro stdlib. Nessun servizio, registry o interoperabilità è obbligatorio per il percorso nativo. |

Il [corpus Node](../evals/test_node_adapter.py) verifica inoltre gli esiti
attesi anche con test ordinari verdi, replay, attribuzione Git e scambio
`evidence/1` opt-in. Queste prove sono locali e non dimostrano adozione.

**Ancora aperti:** M4 DRIFT, decisione Countergreen S4→S5 e chiusura formale
dello Slot 1; dopo questi prerequisiti, pilot prospettico su bump reali con
almeno due team esterni. Prima del canale pubblico restano da verificare marchio
e anteriorità nei mercati rilevanti e disponibilità di slug/namespace. Non
risulta autorizzata l'apertura del pilot né la pubblicazione.
