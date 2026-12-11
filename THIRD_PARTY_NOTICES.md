# Third-Party Notices

Keelpin's core engine, schemas, skill, and verifier have **zero third-party runtime dependencies** (Python 3.11+ standard library only).

For offline, reproducible evaluation of real upstream behavioral changes without network access, `evals/fixtures/real_pypi/wheelhouse/` redistributes unmodified PyPI wheel archives (`.whl`) of the following permissive open-source packages. Each `.whl` archive retains its original `.dist-info/METADATA` and `.dist-info/LICENSE*` notices intact.

| Package | Versions | License | Upstream Project |
|---|---|---|---|
| `Click` | `8.1.8`, `8.2.0` | BSD-3-Clause | Pallets Projects (`pallets/click`) |
| `colorama` | `0.4.6` | BSD-3-Clause | Jonathan Hartley (`tartley/colorama`) |
| `idna` | `3.8`, `3.10` | BSD-3-Clause | Kim Davies (`kjd/idna`) |
| `Markdown` | `3.5.2`, `3.6` | BSD-3-Clause | Python-Markdown (`Python-Markdown/markdown`) |
| `markdown-it-py` | `3.0.0` | MIT | Executable Book Project (`executablebooks/markdown-it-py`) |
| `mdurl` | `0.1.2` | MIT | Taneli Hukkinen (`hukkin/mdurl`) |
| `packaging` | `24.1`, `24.2` | Apache-2.0 OR BSD-2-Clause | Python Packaging Authority (`pypa/packaging`) |
| `Pygments` | `2.19.2` | BSD-2-Clause | Pygments Team (`pygments/pygments`) |
| `python-dateutil` | `2.8.1`, `2.8.2` | Apache-2.0 OR BSD-3-Clause | dateutil contributors (`dateutil/dateutil`) |
| `rich` | `13.9.1`, `13.9.2` | MIT | Textualize (`Textualize/rich`) |
| `six` | `1.17.0` | MIT | Benjamin Peterson (`benjaminp/six`) |
| `urllib3` | `2.2.1`, `2.2.2`, `2.2.3` | MIT | urllib3 contributors (`urllib3/urllib3`) |

No affiliation with or endorsement by any upstream project listed above is implied. All other fixture archives in `evals/fixtures/wheelhouse/`, `evals/fixtures/node/tarballs/`, `examples/python-pip-upgrade/wheelhouse/`, and `examples/node-npm-upgrade/tarballs/` are original synthetic test artifacts authored as part of Keelpin under [LICENSE](LICENSE).
