# Standalone Example — Python (`pyproject.toml` + `pip`)

Zero `.drift/`, zero upstream collaboration, zero network access.

This consumer project (`eu-invoicing-demo`) depends on `invoice-calc`. Its ordinary test suite (`tests/test_vat_service.py`) passes on `1.0.0`, `1.0.1`, and `1.0.2`.

- `1.0.0` -> `1.0.1` silently changes `Decimal.quantize` from `ROUND_HALF_UP` to `ROUND_HALF_EVEN`: `net_eur="100.05"` at `10%` VAT (`10.005`) changes from `"10.01"` to `"10.00"`.
- `1.0.0` -> `1.0.2` preserves commercial `ROUND_HALF_UP`.

## Run From Repository Root

1. Validate the lockfile and on-disk digests:

```sh
python3 -B scripts/keelpin.py validate-lock \
  --lock examples/python-pip-upgrade/behavior.lock.json \
  --repo examples/python-pip-upgrade \
  --find-links examples/python-pip-upgrade/wheelhouse
```

2. Catch the silent breaking patch (`1.0.0` -> `1.0.1`, exits `2` with `modificato`):

```sh
python3 -B scripts/keelpin.py compare \
  --repo examples/python-pip-upgrade \
  --lock behavior.lock.json \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --base-version 1.0.0 \
  --candidate-version 1.0.1 \
  --format md
```

3. Verify the compatible patch (`1.0.0` -> `1.0.2`, exits `0` with `preservato`, `owner_decision: null`):

```sh
python3 -B scripts/keelpin.py compare \
  --repo examples/python-pip-upgrade \
  --lock behavior.lock.json \
  --find-links examples/python-pip-upgrade/wheelhouse \
  --base-version 1.0.0 \
  --candidate-version 1.0.2 \
  --format md
```
