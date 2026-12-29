import json
import unittest
from unittest.mock import patch

from srfc.company import PublicPage, company_context, domain_registration, read_public_page
from srfc.report import render_html
from test_srfc import make_report, resolved


class CompanyTests(unittest.TestCase):
    def test_report_shows_rdap_registrar_visibly(self):
        report = {
            "schema_version": 1, "finished_at": "2026-01-01T00:00:00+00:00",
            "scope": {"seeds": ["example.com"], "active": False},
            "summary": {"candidates": 1, "hosts_with_public_addresses": 1,
                        "open_tcp_endpoints": 0, "tcp_endpoints_checked": 0},
            "assets": [], "warnings": [], "limitations": [], "sources": [],
            "deferred_candidates": [], "ip_inventory": [], "dns_records": [],
            "company": {
                "contacts": [], "organizations": [], "websites": [], "mail_policies": [],
                "website_enabled": False,
                "domain_registration": [{
                    "domain": "example.com", "source": "https://rdap.org/domain/example.com",
                    "status": "ok", "registrar": ["Porkbun LLC"], "dnssec": False,
                    "registration_status": ["active"],
                }],
            },
        }
        html = render_html(report)
        self.assertIn("Domain registrar (RDAP / WHOIS)", html)
        self.assertIn("Porkbun LLC", html)
        self.assertIn("A registrar is not the company.", html)

    def test_role_mailboxes_only_and_organization_not_person(self):
        parser = PublicPage()
        parser.feed('''
          <title>Example Inc</title><meta name="description" content="Business">
          <a href="mailto:support%40example.com?subject=hi">Support</a>
          <p>info@example.com alice.smith@example.com</p>
          <script>security@fake.test</script>
          <script type="application/ld+json">{"@graph":[
             {"@type":"Person","name":"Private person","email":"alice@example.com"},
             {"@type":"Organization","name":"Example Inc","email":"press@example.com"}
          ]}</script>''')
        self.assertEqual(parser.contacts, {"support@example.com", "info@example.com", "press@example.com"})
        self.assertEqual(parser.organizations, [{"name": "Example Inc"}])
        self.assertEqual(parser.description, "Business")

    @patch("srfc.company.fetch_json")
    def test_registration_does_not_retain_registrant_contacts(self, fetch):
        fetch.return_value = {
            "ldhName": "EXAMPLE.COM", "status": ["active"],
            "secureDNS": {"delegationSigned": True},
            "entities": [
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Private person"]]]},
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar Inc"]]]},
            ],
        }
        result = domain_registration("example.com", 1)
        self.assertEqual(result["registrar"], ["Registrar Inc"])
        self.assertNotIn("Private person", json.dumps(result))

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=[])
    @patch("srfc.company.domain_registration", return_value={"domain": "example.com", "status": "ok"})
    @patch("srfc.company.query_dns")
    def test_mail_reporting_contact_has_dns_provenance_without_personal_addresses(self, query, registration, ct, resolve):
        query.return_value = {
            "status": "ok", "source": "https://dns.google/fixture",
            "records": [{"type": 16, "data": "v=DMARC1; rua=mailto:dmarc@example.com,mailto:alice@example.com"}],
        }
        report = make_report()
        company_context(report, 1)
        self.assertEqual(report["summary"]["published_role_mailboxes"], 1)
        self.assertEqual(report["company"]["contacts"][0]["email"], "dmarc@example.com")
        self.assertNotIn("alice@example.com", json.dumps(report["company"]["contacts"]))

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=[])
    @patch("srfc.company.domain_registration", return_value={"domain": "example.com", "status": "ok"})
    @patch("srfc.company.query_dns", side_effect=lambda host, kind, timeout: {
        "host": host, "status": "ok", "records": [], "source": "fixture",
    })
    @patch("srfc.company.read_public_page")
    def test_no_web_collection_without_opt_in(self, read, dns, registration, ct, resolve):
        report = make_report()
        company_context(report, 1)
        read.assert_not_called()
        self.assertEqual(dns.call_count, 3)
        self.assertIn("website collection disabled", render_html(report))

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=[])
    @patch("srfc.company.domain_registration", return_value={"domain": "example.com", "status": "ok"})
    @patch("srfc.company.query_dns", side_effect=lambda host, kind, timeout: {
        "host": host, "status": "ok", "records": [], "source": "fixture",
    })
    @patch("srfc.company.read_public_page")
    def test_bounded_same_host_pages_and_provenance(self, read, dns, registration, ct, resolve):
        read.return_value = '''
        <a href="/contact">Contact</a><a href="/about">About</a>
        <a href="/privacy">Privacy</a><a href="/legal">Legal</a>
        <a href="https://outside.test/contact">Outside</a>
        <a href="https://user@example.com/about-us">Credentials</a>
        <a href="http://example.com/company">HTTP</a>
        <p>security@example.com</p>
        '''
        report = make_report()
        company_context(report, 1, website=True)
        self.assertEqual(read.call_count, 5)
        self.assertTrue(all(call.args[0] == "example.com" for call in read.call_args_list))
        self.assertEqual(report["summary"]["published_role_mailboxes"], 1)
        self.assertEqual(report["company"]["contacts"][0]["source"], "https://example.com/")
        self.assertIn("security@example.com", render_html(report))

    @patch("srfc.company.resolve_host", return_value={
        "addresses": [], "dns_error": None,
    })
    @patch("srfc.company.PinnedHTTPSConnection")
    def test_private_only_dns_never_connects(self, connection, resolve):
        with self.assertRaisesRegex(ValueError, "No public address"):
            read_public_page("example.com", "/", 1)
        connection.assert_not_called()

    @patch("srfc.company.resolve_host", return_value={"addresses": ["8.8.8.8"]})
    @patch("srfc.company.PinnedHTTPSConnection")
    def test_redirect_not_followed_and_connection_closed(self, connection, resolve):
        connection.return_value.getresponse.return_value.status = 302
        with self.assertRaisesRegex(ValueError, "redirects are not followed"):
            read_public_page("example.com", "/", 1)
        connection.return_value.request.assert_called_once()
        connection.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
