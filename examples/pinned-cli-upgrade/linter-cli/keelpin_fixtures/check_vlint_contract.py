"""Consumer behavioral fixture for a pinned linter CLI (vlint-style)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path


def observe(inputs: dict) -> dict:
    cli_bin = os.environ["KEELPIN_CLI_BIN"]
    consumer_root = Path.cwd()
    results = {}
    for label in ("leak_case", "clean_control"):
        target = consumer_root / inputs[label]
        proc = subprocess.run(
            [cli_bin, "--json", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        results[label] = {
            "exit_code": proc.returncode,
            "rules": sorted(item["rule"] for item in payload["diagnostics"]),
            "categories": sorted({item["category"] for item in payload["diagnostics"]}),
        }
    return results
