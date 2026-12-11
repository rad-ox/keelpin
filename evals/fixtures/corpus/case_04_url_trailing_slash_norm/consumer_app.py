"""Consumer request signer wrapping routekit canonical paths."""

from __future__ import annotations

import hashlib
import hmac

from routekit import canonical_path


def sign_request(method: str, raw_path: str, secret: str) -> dict[str, str]:
    cpath = canonical_path(raw_path)
    payload = f"{method.upper()}\n{cpath}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return {"canonical_path": cpath, "signature": sig}
