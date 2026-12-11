"""Transitive codec — 2.0.1 (patch silently strips surrounding whitespace)."""


def decode_token(raw: bytes) -> str:
    return raw.decode("utf-8").strip()
