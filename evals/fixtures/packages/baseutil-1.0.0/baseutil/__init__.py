"""Consumer base utility helper."""


def wrap_envelope(label: str, body: str) -> dict[str, str]:
    return {"label": label, "body": body}
