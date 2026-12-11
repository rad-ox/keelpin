"""Client wrapper — 1.0.0 (delegates decoding to transitive corecodec)."""

from corecodec import decode_token


def fetch_token(raw: bytes) -> str:
    return decode_token(raw)
