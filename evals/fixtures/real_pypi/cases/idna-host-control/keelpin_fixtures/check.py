from consumer_app import tenant_dns_name


def observe(inputs):
    return tenant_dns_name(inputs["hostname"])
