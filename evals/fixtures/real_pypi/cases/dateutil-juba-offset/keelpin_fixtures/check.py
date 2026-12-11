from consumer_app import settlement_utc


def observe(inputs):
    return settlement_utc(inputs["local_time"], inputs["zone"])
