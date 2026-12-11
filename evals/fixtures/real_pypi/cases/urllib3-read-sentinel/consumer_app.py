from io import BytesIO

from urllib3.response import HTTPResponse


def read_export(payload, limit):
    with HTTPResponse(body=BytesIO(payload.encode("ascii")), preload_content=False) as response:
        try:
            return {"body": response.read(limit).decode("ascii"), "error": None}
        except RuntimeError as error:
            return {"body": "", "error": type(error).__name__}
