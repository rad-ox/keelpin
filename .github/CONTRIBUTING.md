# Contributing

- Keep changes small enough to review against the [lock and comparison semantics](../references/lock-and-comparison-semantics.md). Include a check that distinguishes the intended behavior from a plausible regression.
- Keep the Python 3.11+ CLI standard-library-only. The Python adapter uses local pip; the Node adapter uses Node 20+ and local npm. Keep the native workflow independent of external services or collaboration.
- Preserve `owner_decision: null` and `action_authority: "none"`. A preserved observation is not permission to upgrade a dependency or delete a workaround.
- Use local, hash-pinned fixtures. Never commit secrets, keys, or consumer data that cannot be shared. Bundled third-party wheels retain their upstream license terms.

Run `make ci` with Python 3.11+ (with pip), Node 20+ (with npm), Git, and GNU Make. `make test-fast`, `make skill-check`, and `make demo` cover narrower changes. No installation is required. `make install-local` is optional and uses locally available build tooling without fetching packages.

The source checkout checks a local allowlisted export with `make export-check`. That check does not publish anything; the export itself does not include the exporter or internal planning material.

Contributions to Keelpin are licensed under the [MIT License](../LICENSE). Follow the [Code of Conduct](CODE_OF_CONDUCT.md), report vulnerabilities through the [private reporting process](SECURITY.md), and use the [issue tracker](https://github.com/rad-ox/keelpin/issues) for other issues.
