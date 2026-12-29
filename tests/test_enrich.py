import base64
import hashlib
import json
import unittest
import urllib.error
from unittest.mock import patch

from srfc.enrich import build_ip_inventory, enrich_ip, enrich_report, fetch_json, query_dns
from srfc.report import render_html, render_ip_csv
from test_srfc import make_report, resolved


class EnrichmentTests(unittest.TestCase):
    @patch("srfc.enrich.urllib.request.urlopen")
    def test_rate_limit_is_surfaced_without_immediate_retry(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError("https://rdap.org/", 429, "rate limited", {}, None)
        with self.assertRaises(urllib.error.HTTPError):
            fetch_json("https://rdap.org/", 1)
        self.assertEqual(urlopen.call_count, 1)

    def test_ip_inventory_deduplicates_and_preserves_sources_and_hosts(self):
        report = {"assets": [
            {"host": "example.com", "addresses": ["8.8.8.8"]},
            {"host": "www.example.com", "addresses": ["8.8.8.8"]},
        ], "dns_records": [{
            "host": "example.com", "query_type": "AAAA", "records": [
                {"type": 28, "data": "2001:4860:4860::8888"},
                {"type": 1, "data": "8.8.8.8"},
                {"type": 1, "data": "127.0.0.1"},
            ],
        }]}
        entries = build_ip_inventory(report)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["hosts"], ["example.com", "www.example.com"])
        self.assertEqual(entries[0]["address_sources"], ["Google Public DNS", "system_resolver"])
        self.assertEqual(entries[1]["family"], 6)

    @patch("srfc.enrich.fetch_json", return_value={"Status": 0, "Answer": [
        {"name": "example.com.", "type": 15, "TTL": 300, "data": "10 mx.external.test."},
    ]})
    def test_mx_dependency_is_recorded_not_added_to_scan_scope(self, fetch):
        result = query_dns("example.com", "MX", 1)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["records"][0]["data"], "10 mx.external.test.")
        self.assertEqual(result["host"], "example.com")

    @patch("srfc.enrich.fetch_json", return_value={"Status": 0, "Answer": [
        {"name": "example.com.", "type": 1, "data": "not-an-address"},
    ]})
    def test_malformed_public_dns_answer_is_an_explicit_source_error(self, fetch):
        result = query_dns("example.com", "A", 1)
        self.assertEqual(result["status"], "error")
        self.assertIn("error", result)

    @patch("srfc.enrich.fetch_json", side_effect=TimeoutError("unavailable"))
    def test_ip_source_failures_remain_visible_not_fake_empty_success(self, fetch):
        entry = build_ip_inventory({
            "assets": [{"host": "example.com", "addresses": ["8.8.8.8"]}]
        })[0]
        result = enrich_ip(entry, 1)
        self.assertEqual(result["enrichment_status"], "partial")
        self.assertEqual(len(result["errors"]), 3)
        self.assertIsNone(result["routing"])
        self.assertIsNone(result["registration"])

    @patch("srfc.enrich.fetch_json")
    def test_successful_routing_and_registration_omit_personal_contacts(self, fetch):
        fetch.side_effect = [
            {"status": "ok", "data": {"resource": "8.8.8.0/24", "announced": True,
             "asns": [{"asn": 15169, "holder": "GOOGLE"}]}},
            {"startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
             "name": "GOOGLE", "country": "US", "entities": [{"email": "not-retained"}]},
            {"Status": 0, "Answer": [
                {"name": "8.8.8.8.in-addr.arpa.", "type": 12, "data": "dns.google."}
            ]},
        ]
        entry = build_ip_inventory({
            "assets": [{"host": "example.com", "addresses": ["8.8.8.8"]}]
        })[0]
        result = enrich_ip(entry, 1)
        self.assertEqual(result["routing"]["asns"][0]["asn"], 15169)
        self.assertEqual(result["registration"]["country"], "US")
        self.assertEqual(result["reverse_dns"], ["dns.google"])
        self.assertEqual(result["enrichment_status"], "ok")
        self.assertNotIn("not-retained", json.dumps(result))

    @patch("srfc.enrich.fetch_json")
    def test_wrong_registered_range_is_not_accepted(self, fetch):
        fetch.side_effect = [
            TimeoutError("routing unavailable"),
            {"startAddress": "2001:4860::", "endAddress": "2001:4860::ffff"},
            {"Status": 3},
        ]
        entry = build_ip_inventory({
            "assets": [{"host": "example.com", "addresses": ["8.8.8.8"]}]
        })[0]
        result = enrich_ip(entry, 1)
        self.assertIsNone(result["registration"])
        self.assertIn("does not contain", result["errors"][1]["error"])

    def test_csv_exports_unique_ips_without_spreadsheet_formula_execution(self):
        report = {"assets": [{"host": "example.com", "addresses": ["8.8.8.8"]}]}
        report["ip_inventory"] = build_ip_inventory(report)
        report["ip_inventory"][0]["routing"] = {
            "prefix": "8.8.8.0/24", "asns": [{"asn": 15169, "holder": "=FAKE()"}],
        }
        csv = render_ip_csv(report)
        self.assertIn("'=FAKE()", csv)
        self.assertEqual(csv.count("8.8.8.8"), 1)
        self.assertIn("example.com", csv)

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["api.example.com"])
    @patch("srfc.enrich.enrich_ip", side_effect=lambda entry, timeout: entry)
    @patch("srfc.enrich.query_dns")
    def test_subdomain_address_records_do_not_extend_active_scope(self, query, enrich, ct, resolve):
        query.side_effect = lambda host, record_type, timeout: {
            "host": host, "query_type": record_type, "status": "ok",
            "source": "fixture", "records": [],
        }
        report = make_report()
        enrich_report(report, 1, 2)
        requested = {(call.args[0], call.args[1]) for call in query.call_args_list}
        self.assertIn(("example.com", "MX"), requested)
        self.assertIn(("api.example.com", "AAAA"), requested)
        self.assertNotIn(("api.example.com", "MX"), requested)
        self.assertFalse(report["scope"]["active"])
        self.assertEqual(report["summary"]["tcp_endpoints_checked"], 0)

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=[])
    def test_html_script_hash_and_embedded_download_match_actual_content(self, ct, resolve):
        report = make_report()
        document = render_html(report)
        script = document.split("<script data-srfc>", 1)[1].split("</script>", 1)[0]
        expected = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{expected}'", document)
        payload = document.split("data:application/json;base64,", 1)[1].split('"', 1)[0]
        self.assertEqual(json.loads(base64.b64decode(payload)), report)
        self.assertIn('id="ip-inventory"', document)
        self.assertIn("8.8.8.8", document)


if __name__ == "__main__":
    unittest.main()
