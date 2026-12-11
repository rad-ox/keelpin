from consumer_app import read_export


def observe(inputs):
    return read_export(inputs["payload"], inputs["limit"])
