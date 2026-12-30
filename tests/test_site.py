import ipaddress
import json
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from scripts.build_site import demo_report
from srfc.report import (
    merge_brand, merge_reports, report_brand, render_pdf_html, resource_graph, save_reports,
)


class SiteTests(unittest.TestCase):
    def test_resource_graph_contains_only_resolved_hosts_and_open_services(self):
        report = demo_report()
        report["assets"].append({
            "host": "missing.example", "addresses": [], "checks": [],
        })
        graph = resource_graph(report)
        self.assertIn("Resource graph", graph)
        self.assertIn("RESOLVED HOST", graph)
        self.assertNotIn("missing.example", graph)
        self.assertIn("open services", graph)

    def test_merge_reports_preserves_surface_and_adds_dast(self):
        base = demo_report()
        base["scope"]["seeds"] = ["example.com"]
        base["scope"]["external_dast"] = False
        additions = {
            "finished_at": "2099-01-01T00:00:00+00:00",
            "scope": {
                "seeds": ["www.example.com"], "external_dast": True,
                "dast_target": "https://www.example.com/",
            },
            "dast": {"status": "completed", "alerts": [{"rule_id": "10038"}]},
            "web": {"sites": [], "requests": 0, "javascript": True},
            "sources": [{"type": "dast", "status": "completed"}],
            "warnings": [], "limitations": ["DAST alerts are unverified."],
        }
        merged = merge_reports(base, additions)
        self.assertEqual(merged["assets"], base["assets"])
        self.assertEqual(merged["ip_inventory"], base["ip_inventory"])
        self.assertEqual(merged["dast"]["status"], "completed")
        self.assertTrue(merged["scope"]["external_dast"])
        self.assertEqual(merged["finished_at"], "2099-01-01T00:00:00+00:00")

    def test_merge_reports_rejects_an_unrelated_dast_target(self):
        base = demo_report()
        with self.assertRaises(ValueError):
            merge_reports(base, {
                "scope": {"seeds": ["evil.example"], "external_dast": True},
            })

    def test_pdf_renderer_uses_dedicated_dark_layout_sections(self):
        report = demo_report()
        document = render_pdf_html(report)
        self.assertIn("@page { size: A4; margin: 0;", document)
        self.assertIn("Executive summary", document)
        self.assertIn("Assets and IP inventory", document)
        self.assertIn("DNS and discovery sources", document)
        self.assertIn("Web and DAST findings", document)
        self.assertIn("background: #080d17", document)
        self.assertNotIn("data-web-screen", document)

    def test_branding_uses_only_bounded_raster_data(self):
        report = demo_report()
        branding = {
            "web": {"sites": [{
                "brand": {
                    "url": "https://app.example/logo.png",
                    "content_type": "image/png",
                    "data": "iVBORw0KGgoAAAANSUhEUg==",
                },
            }]},
        }
        branded = merge_brand(report, branding)
        self.assertTrue(report_brand(branded)["data_uri"].startswith("data:image/png;base64,"))
        document = render_pdf_html(branded)
        self.assertIn("data:image/png;base64,", document)
        self.assertIn("<h1>Acme</h1>", document)
        bad = {"web": {"sites": [{"brand": {
            "url": "https://app.example/logo.svg",
            "content_type": "image/svg+xml",
            "data": "PHN2Zz48c2NyaXB0Pg==",
        }}]}}
        with self.assertRaises(AssertionError):
            self.assertIsNotNone(report_brand(bad))

    def test_pdf_ports_and_version_analysis_are_visible(self):
        report = demo_report()
        asset = report["assets"][0]
        asset["checks"] = [{
            "address": "203.0.113.10", "port": 22, "state": "open",
            "service": {
                "protocol": "ssh",
                "software": [{"product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.18"}],
            },
            "nmap": {
                "service": {"name": "ssh", "product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.18",
                            "method": "probed", "conf": "10"},
                "cpe": ["cpe:/a:openbsd:openssh:8.9p1"],
            },
            "vulnerability_analysis": [{
                "product": "OpenSSH", "observed_version": "8.9p1 Ubuntu 3ubuntu0.18",
                "classification": "versioned_ubuntu_package_fingerprint",
                "checked": [{"id": "CVE-2024-6387", "status": "fixed_in_ubuntu_backport"}],
                "limitation": "Banner match.",
            }],
        }]
        document = render_pdf_html(report)
        self.assertIn("OpenSSH 8.9p1 Ubuntu 3ubuntu0.18", document)
        self.assertIn("versioned_ubuntu_package_fingerprint", document)
        self.assertIn("CVE-2024-6387", document)
        self.assertNotIn("No observations.", document.split("Web discovery")[0])

    def test_local_navigation_and_iframes_do_not_depend_on_directory_index_resolution(self):
        class Links(HTMLParser):
            def __init__(self):
                super().__init__()
                self.paths = []

            def handle_starttag(self, tag, attrs):
                for key, value in attrs:
                    if key in {"href", "src"}:
                        url = urlsplit(value)
                        if not url.scheme and not url.netloc and url.path:
                            self.paths.append(url.path)

        docs = Path(__file__).resolve().parents[1] / "docs"
        for page in ["index.html", "guide.html"]:
            links = Links()
            links.feed((docs / page).read_text())
            for path in links.paths:
                with self.subTest(page=page, path=path):
                    self.assertTrue(Path(path).suffix, "Local previews require an explicit file")
                    if path != "demo/index.html":
                        self.assertTrue((docs / path).is_file())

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
