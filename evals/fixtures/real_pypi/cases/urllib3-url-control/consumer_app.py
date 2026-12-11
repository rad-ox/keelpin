from urllib3.util import parse_url


def route_key(url):
    parsed = parse_url(url)
    return {"origin": f"{parsed.scheme}://{parsed.host}", "target": parsed.request_uri}
