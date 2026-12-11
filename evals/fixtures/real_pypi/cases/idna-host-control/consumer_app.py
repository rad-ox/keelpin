import idna


def tenant_dns_name(hostname):
    return {"dns_name": idna.encode(hostname, uts46=True).decode("ascii")}
