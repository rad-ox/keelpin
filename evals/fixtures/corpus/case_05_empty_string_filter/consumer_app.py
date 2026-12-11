"""Consumer PATCH query builder wrapping querykit."""

from __future__ import annotations

from querykit import encode_params


def build_patch_query(fields: dict[str, str | None]) -> str:
    qs = encode_params(fields)
    if not isinstance(qs, str):
        raise TypeError("expected string query")
    return qs
