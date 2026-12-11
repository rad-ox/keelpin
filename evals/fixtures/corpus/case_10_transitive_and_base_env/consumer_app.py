"""Consumer app importing auxtag (base_requirements), baseutil (base_artifacts), and netclient (target + transitive corecodec)."""

from __future__ import annotations

from auxtag import tag_record
from baseutil import wrap_envelope
from netclient import fetch_token


def decode_and_envelope(prefix: str, raw_ascii: str) -> dict[str, str]:
    decoded = fetch_token(raw_ascii.encode("utf-8"))
    tagged = tag_record(prefix, decoded)
    return wrap_envelope("token", tagged)
