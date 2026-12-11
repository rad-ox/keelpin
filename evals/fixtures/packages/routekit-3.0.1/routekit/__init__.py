"""URL path canonicalization — 3.0.1 (preserves trailing slash)."""

from __future__ import annotations

import posixpath


def canonical_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    trailing = raw_path.endswith("/")
    norm = posixpath.normpath(raw_path)
    if not norm.startswith("/"):
        norm = "/" + norm
    if trailing and norm != "/" and not norm.endswith("/"):
        norm += "/"
    return norm
