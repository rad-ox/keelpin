import unittest

from consumer_app import tenant_dns_name


class TenantTests(unittest.TestCase):
    def test_ascii_host_and_dns_result_schema(self):
        self.assertEqual(tenant_dns_name("Tenant.Example"), {"dns_name": "tenant.example"})


if __name__ == "__main__":
    unittest.main()
