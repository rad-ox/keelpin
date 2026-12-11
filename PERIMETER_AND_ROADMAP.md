# Keelpin — Perimetro pubblico

## Artefatto e decisione del manutentore

Il lock comportamentale è di proprietà del consumer. `compare` risponde a «quali proprietà consumer sono cambiate?» per le versioni e le fixture verificate. `delete-check` valuta «Il fallback serve ancora nelle versioni supportate?» senza rimuovere codice. La decisione resta al manutentore: `owner_decision: null`, `action_authority: "none"`.

Vedi il [changelog](docs/CHANGELOG.md) e i [limiti delle verifiche locali](docs/t1-t5-barriers.md).
