from consumer_app import route_key


def observe(inputs):
    return route_key(inputs["url"])
