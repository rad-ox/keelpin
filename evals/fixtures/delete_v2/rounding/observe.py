from consumer_app import enabled, format_invoice


def observe(inputs):
    return format_invoice(inputs["amount"], inputs["variant"])


def observe_state(inputs):
    return "enabled" if enabled(inputs["variant"]) else "disabled"
