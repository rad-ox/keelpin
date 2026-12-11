"""Transitive codec — 2.0.0 (preserves exact bytes/whitespace in decoded token)."""


def decode_token(raw: bytes) -> str:
    return raw.decode("utf-8")
