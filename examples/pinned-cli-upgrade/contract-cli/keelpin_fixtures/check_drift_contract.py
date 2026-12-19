"""Consumer behavioral fixture for a pinned contract CLI (drift-style)."""

from __future__ import annotations

import json
import os
import subprocess


def observe(inputs: dict) -> dict:
    cli_bin = os.environ["KEELPIN_CLI_BIN"]
    ver_proc = subprocess.run(
        [cli_bin, "version", "--json"],
        capture_output=True,
        text=True,
        check=True,
    )
    ver_doc = json.loads(ver_proc.stdout)

    rev_proc = subprocess.run(
        [cli_bin, "review", inputs["contract"], "--detail", "guided", "--as", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    rev_doc = json.loads(rev_proc.stdout)
    snap = rev_doc.get("review_snapshot") or {}
    return {
        "effective_edition": ver_doc.get("effective_edition"),
        "has_core_free": "core_free" in (ver_doc.get("capabilities") or []),
        "review_exit": rev_proc.returncode,
        "guided_schema": rev_doc.get("schema"),
        "top_level_review_ref": "review_ref" in rev_doc,
        "nested_review_ref_prefix": str(snap.get("review_ref", "")).startswith("sha256:"),
    }
