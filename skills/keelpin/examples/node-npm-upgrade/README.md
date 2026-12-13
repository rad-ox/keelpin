# Offline npm upgrade example

The invoice service expects half-up tax rounding. `taxround` 1.0.1 switches to
half-even without breaking the ordinary tests, which only exercise non-ties.
Version 1.0.2 is a compatible alternative to the 1.0.0 baseline.

In a disposable copy of this directory, run with Node 20 or newer and npm:

```sh
for version in 1.0.0 1.0.1 1.0.2; do
  npm install --offline --no-audit --no-fund --no-save --ignore-scripts "./tarballs/taxround-$version.tgz" || exit 1
  node --test || exit 1
  TZ=UTC node --input-type=module -e '
    import { observe } from "./keelpin_fixtures/check_tax_tie.mjs";
    console.log(JSON.stringify(observe({ net_cents: 10005, rate_basis_points: 1000 })));
  ' || exit 1
done
```

| Version | Ordinary tests | Fixture observation |
| --- | --- | --- |
| 1.0.0 | Pass | `{"tax_cents":1001}` |
| 1.0.1 | Pass | `{"tax_cents":1000}` (changed) |
| 1.0.2 | Pass | `{"tax_cents":1001}` (preserved) |

[`behavior.lock.json`](behavior.lock.json) records the fixture input, expected output
and SHA-256 pins. From the Keelpin repository root, use the installed `keelpin`
command (or replace `keelpin` with `python3 -B scripts/keelpin.py`):

```sh
# Expected: modificato (exit 2)
keelpin compare --repo examples/node-npm-upgrade --lock behavior.lock.json \
  --find-links examples/node-npm-upgrade/tarballs --base-version 1.0.0 --candidate-version 1.0.1

# Expected: preservato (exit 0)
keelpin compare --repo examples/node-npm-upgrade --lock behavior.lock.json \
  --find-links examples/node-npm-upgrade/tarballs --base-version 1.0.0 --candidate-version 1.0.2
```

These commands install verified tarballs offline in scratch and stage ESM
imports there. They do not create `node_modules` in the example checkout.

From the repository root, rebuild the checked-in archives with
`python3 -B scripts/build_node_tarballs.py` or verify their exact bytes with
`python3 -B scripts/build_node_tarballs.py --check`.
