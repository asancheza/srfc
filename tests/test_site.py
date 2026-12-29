import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.build_site import demo_report
from srfc.report import save_reports


class SiteTests(unittest.TestCase):
    @patch("socket.socket", side_effect=AssertionError("Site build must be offline"))
    @patch("socket.getaddrinfo", side_effect=AssertionError("Site build must not resolve targets"))
    def test_public_demo_build_is_offline_and_contains_only_example_assets(self, resolve, connect):
        with tempfile.TemporaryDirectory() as temporary:
            save_reports(demo_report(), Path(temporary))
            report = json.loads((Path(temporary) / "report.json").read_text())
            document = (Path(temporary) / "report.html").read_text()
            self.assertIn("Synthetic demo", document)
            self.assertIn("SYNTHETIC DEMO", document)
            documentation_ranges = [
                ipaddress.ip_network(value)
                for value in ["192.0.2.0/24", "198.51.100.0/24",
                              "203.0.113.0/24", "2001:db8::/32"]
            ]
            for asset in report["assets"]:
                self.assertTrue(asset["host"].endswith(".example"))
                for value in asset["addresses"]:
                    address = ipaddress.ip_address(value)
                    self.assertTrue(any(address in network for network in documentation_ranges))
            resolve.assert_not_called()
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
