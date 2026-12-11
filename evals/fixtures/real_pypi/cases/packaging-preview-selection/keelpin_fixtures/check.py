from consumer_app import eligible_releases


def observe(inputs):
    return eligible_releases(inputs["constraint"], inputs["offered"])
