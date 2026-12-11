"""URL path canonicalization — 3.1.0 (minor change: strips trailing slash)."""

from __future__ import annotations

import posixpath


def canonical_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    norm = posixpath.normpath(raw_path)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm
