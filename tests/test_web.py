import json
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

from srfc.cli import main
from srfc.lab import (
    canonical_redirect_target, collect_alerts, external_target, load_auth_profile,
    sanitized_alert, verify_auth_surfaces, verify_cookie_attributes, verify_exact_path, verify_target,
)
from srfc.lab_guard import Budget, allowed_request, handler_for
from srfc.report import render_html
from srfc.web import _read_public_url, discover_site, safe_url


HTML = """<!doctype html><html><body>
<a href="/login">Sign in</a>
<a href="https://idp.example/oauth/authorize?client_secret=hidden">SSO</a>
<a href="/logout">Leave</a>
<a href="https://evil.example/login">External login</a>
<a href="https://assistant.example/?q=authorize+this+page">Not SSO</a>
<form action="/session" method="post">
  <input type="hidden" name="csrf" value="secret-token">
  <input type="password" name="password" value="do-not-keep">
</form>
</body></html>"""


def fetch_factory(pages):
    seen = []

    def fetch(url, timeout):
        seen.append(url)
        if url not in pages:
            raise OSError("not fixture")
        body, status, content_type, location = pages[url]
        return body, {"status": status, "content_type": content_type, "bytes": len(body), "location": location}

    return seen, fetch


class WebDiscoveryTests(unittest.TestCase):
    def test_login_sso_and_sensitive_routes_stay_bounded(self):
        home = "http://app.example/"
        pages = {
            home: (HTML.encode(), 200, "text/html", None),
            "http://app.example/robots.txt": (b"User-agent: *\n", 200, "text/plain", None),
            "http://app.example/sitemap.xml": (b"<urlset></urlset>", 200, "application/xml", None),
            "http://app.example/login": (b"<html>login</html>", 200, "text/html", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=10, seconds=5)
        self.assertEqual(result["logins"], [{
            "url": home, "action": "http://app.example/session", "method": "POST",
            "input_types": ["hidden", "password"], "submitted": False, "action_in_scope": True,
        }])
        self.assertIn({"url": "https://idp.example/oauth/authorize?client_secret=%5Bredacted%5D",
                       "source": home, "status": "external_reference_not_visited"}, result["external_auth"])
        self.assertNotIn("http://app.example/logout", seen)
        self.assertFalse(any("evil.example" in url for url in seen))
        self.assertFalse(any("assistant.example" in item["url"] for item in result["external_auth"]))
        self.assertTrue(any("assistant.example" in item["url"] for item in result["external_links"]))
        exported = json.dumps(result)
        self.assertNotIn("secret-token", exported)
        self.assertNotIn("do-not-keep", exported)
        self.assertNotIn("secret-token", exported)
        self.assertNotIn("client_secret=hidden", exported)

    def test_logo_candidates_are_safe_raster_assets_only(self):
        home = "https://app.example/"
        logo = b"\x89PNG\r\n\x1a\nfixture"
        pages = {
            home: (
                b'<img id="navbar-logo" src="/brand.png"><link rel="icon" href="/favicon.ico">',
                200, "text/html", None,
            ),
            "https://app.example/robots.txt": (b"", 404, "text/plain", None),
            "https://app.example/sitemap.xml": (b"", 404, "application/xml", None),
            "https://app.example/llms.txt": (b"", 404, "text/plain", None),
            "https://app.example/llms-full.txt": (b"", 404, "text/plain", None),
            "https://app.example/brand.png": (logo, 200, "image/png", None),
            "https://app.example/favicon.ico": (b"icon", 200, "image/x-icon", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=8, seconds=5)
        self.assertIn("https://app.example/brand.png", seen)
        self.assertEqual(result["brand"]["content_type"], "image/png")
        self.assertIn(b"PNG", __import__("base64").b64decode(result["brand"]["data"]))

    def test_openapi_paths_are_recorded_without_submitting_post(self):
        home = "https://api.example/"
        pages = {
            home: (b"<html>api</html>", 200, "text/html", None),
            "https://api.example/robots.txt": (b"", 404, "text/plain", None),
            "https://api.example/sitemap.xml": (b"", 404, "application/xml", None),
            "https://api.example/llms.txt": (b"", 404, "text/plain", None),
            "https://api.example/llms-full.txt": (b"", 404, "text/plain", None),
            "https://api.example/openapi.json": (
                json.dumps({
                    "openapi": "3.0.0",
                    "paths": {
                        "/items": {"get": {}, "post": {}},
                        "/users/{id}": {"delete": {}},
                    },
                }).encode(),
                200, "application/json", None,
            ),
            "https://api.example/swagger.json": (b"", 404, "application/json", None),
            "https://api.example/graphql": (b"", 404, "application/json", None),
            "https://api.example/items": (b"[]", 200, "application/json", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=12, seconds=5)
        endpoints = result["endpoints"]
        self.assertTrue(any(
            endpoint["url"] == "https://api.example/items" and endpoint["method"] == "POST"
            for endpoint in endpoints
        ))
        self.assertTrue(any(endpoint["method"] == "DELETE" for endpoint in endpoints))
        self.assertIn("https://api.example/items", seen)
        self.assertNotIn("https://api.example/users/%7Bid%7D", seen)

    def test_ajax_login_template_and_sitemap_index_are_prioritized(self):
        home = "https://shop.example/"
        pages = {
            home: (
                b'<a href="javascript:;" data-ajax-load-template="/template/login">Login</a>',
                200, "text/html", None,
            ),
            "https://shop.example/robots.txt": (b"User-agent: *", 200, "text/plain", None),
            "https://shop.example/sitemap.xml": (
                b'<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                b'<sitemap><loc>https://shop.example/products.xml</loc></sitemap></sitemapindex>',
                200, "application/xml", None,
            ),
            "https://shop.example/llms.txt": (b"", 404, "text/plain", None),
            "https://shop.example/llms-full.txt": (b"", 404, "text/plain", None),
            "https://shop.example/products.xml": (
                b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                b'<url><loc>https://shop.example/product-one</loc></url>'
                b'<url><loc>https://shop.example/product-two</loc></url></urlset>',
                200, "application/xml", None,
            ),
            "https://shop.example/template/login": (
                b'<form action="/session" method="post"><input type="email"><input type="password"></form>',
                200, "text/html", None,
            ),
            "https://shop.example/product-one": (b"", 404, "text/html", None),
            "https://shop.example/product-two": (b"", 404, "text/html", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=8, seconds=5)
        self.assertIn("https://shop.example/products.xml", result["referenced_urls"])
        self.assertIn("https://shop.example/product-one", result["referenced_urls"])
        self.assertIn("https://shop.example/product-two", result["referenced_urls"])
        self.assertIn("https://shop.example/template/login", seen)
        self.assertEqual(result["logins"][0]["action"], "https://shop.example/session")

    def test_same_origin_javascript_endpoints_and_non_auth_forms_are_discovered(self):
        home = "https://shop.example/"
        pages = {
            home: (
                b'<script src="/assets/app.js"></script><form action="/search" method="get">'
                b'<input name="q" type="search"></form>',
                200, "text/html", None,
            ),
            "https://shop.example/robots.txt": (b"", 404, "text/plain", None),
            "https://shop.example/sitemap.xml": (b"", 404, "text/plain", None),
            "https://shop.example/llms.txt": (b"", 404, "text/plain", None),
            "https://shop.example/llms-full.txt": (b"", 404, "text/plain", None),
            "https://shop.example/assets/app.js": (
                b'fetch("/api/products?q=test"); axios.post("/api/cart"); window.url="/graphql";',
                200, "application/javascript", None,
            ),
            "https://shop.example/api/products?q=test": (b"{}", 200, "application/json", None),
            "https://shop.example/api/cart": (b"{}", 200, "application/json", None),
            "https://shop.example/graphql": (b"{}", 200, "application/json", None),
            "https://shop.example/search": (b"<html>search</html>", 200, "text/html", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=15, seconds=5)
        self.assertEqual(result["forms"][0]["action"], "https://shop.example/search")
        self.assertIn("https://shop.example/assets/app.js", seen)
        self.assertTrue(any(
            endpoint["url"] == "https://shop.example/api/products?q=%5Bredacted%5D"
            for endpoint in result["endpoints"]
        ))
        self.assertTrue(any(
            endpoint["url"] == "https://shop.example/api/cart" and endpoint["method"] == "POST"
            for endpoint in result["endpoints"]
        ))
        self.assertTrue(any(endpoint["url"] == "https://shop.example/graphql" for endpoint in result["endpoints"]))

    def test_off_origin_redirect_and_sitemap_entities_are_rejected(self):
        home = "http://app.example/"
        seen, fetch = fetch_factory({
            home: (b"", 302, "text/plain", "https://evil.example/login"),
            "http://app.example/robots.txt": (b"", 404, "text/plain", None),
            "http://app.example/sitemap.xml": (
                b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><urlset><loc>&xxe;</loc></urlset>",
                200, "application/xml", None,
            ),
        })
        result = discover_site(home, fetch=fetch, max_pages=5, seconds=5)
        self.assertFalse(any("evil.example" in url for url in seen))
        self.assertTrue(result["errors"])
        self.assertEqual(result["http_errors"], [{
            "url": "http://app.example/robots.txt", "status": 404, "content_type": "text/plain",
        }])
        self.assertNotIn("root:", json.dumps(result))
        self.assertNotIn("/etc/passwd", json.dumps(result))

    def test_same_site_redirect_and_llms_links_are_discovered(self):
        home = "https://app.example/"
        pages = {
            home: (b"", 301, "text/html", "https://www.app.example/"),
            "https://www.app.example/": (
                b"<html><a href='/product'>Product</a></html>", 200, "text/html", None,
            ),
            "https://app.example/robots.txt": (b"", 301, "text/plain", "https://www.app.example/robots.txt"),
            "https://app.example/sitemap.xml": (b"", 404, "text/html", None),
            "https://app.example/llms.txt": (b"", 301, "text/plain", "https://www.app.example/llms.txt"),
            "https://app.example/llms-full.txt": (b"", 404, "text/plain", None),
            "https://www.app.example/robots.txt": (b"User-agent: *", 200, "text/plain", None),
            "https://www.app.example/llms.txt": (
                b"# App\\n- [Product](https://www.app.example/product/)\\nhttps://www.app.example/docs/",
                200, "text/plain", None,
            ),
            "https://www.app.example/product": (b"<html>product</html>", 200, "text/html", None),
            "https://www.app.example/product/": (b"<html>product</html>", 200, "text/html", None),
            "https://www.app.example/docs/": (b"<html>docs</html>", 200, "text/html", None),
        }
        seen, fetch = fetch_factory(pages)
        result = discover_site(home, fetch=fetch, max_pages=20, seconds=5)
        self.assertIn("https://www.app.example/product/", result["referenced_urls"])
        self.assertIn("https://www.app.example/docs/", result["referenced_urls"])
        self.assertIn("https://www.app.example/", seen)
        self.assertFalse(any("evil.example" in url for url in seen))

    def test_private_targets_and_query_values_are_not_exported(self):
        with self.assertRaises(OSError):
            _read_public_url("http://127.0.0.1/admin?password=secret", 1)
        self.assertEqual(
            safe_url("https://app.example/reset?password=secret&ok=1"),
            "https://app.example/reset?password=%5Bredacted%5D&ok=%5Bredacted%5D",
        )

    def test_active_flags_are_independent(self):
        with self.assertRaises(SystemExit):
            main(["example.com", "--web"])
        with self.assertRaises(SystemExit):
            main(["example.com", "--recon-wide"])
        with self.assertRaises(SystemExit):
            main(["lab", "--profile", "sqli"])


class GuardTests(unittest.TestCase):
    def test_request_allowlist(self):
        headers = {"Content-Length": "0"}
        self.assertTrue(allowed_request(
            "GET", "http://juice.lab:3000/rest/products/search?q=apple", headers))
        self.assertFalse(allowed_request(
            "GET", "http://juice.lab:3000/rest/products/search?q=apple&token=secret", headers))
        self.assertFalse(allowed_request("GET", "http://evil.test/", headers))
        self.assertFalse(allowed_request("POST", "http://juice.lab:3000/rest/products/search?q=apple", headers))
        self.assertTrue(allowed_request(
            "POST", "http://juice.lab:3000/rest/user/login", {"Content-Length": "12"}, "broad"))
        self.assertFalse(allowed_request(
            "POST", "http://evil.test/login", {"Content-Length": "0"}, "broad"))
        self.assertFalse(allowed_request(
            "CONNECT", "http://juice.lab:3000/", {"Content-Length": "0"}, "broad"))
        self.assertFalse(allowed_request(
            "GET", "http://user:pass@juice.lab:3000/", {"Content-Length": "0"}, "broad"))

    def test_live_guard_blocks_scope_and_budget(self):
        budget = Budget(1, 5)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(budget, "control-secret"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        port = server.server_address[1]

        def request(method, path, headers=None):
            connection = HTTPConnection("127.0.0.1", port, timeout=3)
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            body = response.read()
            connection.close()
            return response.status, body

        status, body = request("GET", "/__srfc_guard__/status")
        self.assertEqual(status, 403)
        self.assertNotIn(b"control-secret", body)
        status, body = request("GET", "http://evil.test/login")
        self.assertEqual(status, 403)
        self.assertEqual(budget.requests, 0)
        status, _ = request("GET", "http://juice.lab:3000/")
        self.assertEqual(status, 502)
        self.assertEqual(budget.requests, 1)
        status, _ = request("GET", "http://juice.lab:3000/robots.txt")
        self.assertEqual(status, 429)
        self.assertGreaterEqual(budget.blocked, 1)


class ExternalDastTests(unittest.TestCase):
    @patch("srfc.lab.verify_get")
    def test_two_accounts_compare_only_explicit_owned_objects(self, verify_get):
        responses = [
            {"status": 200, "body_sha256": "owner-a", "body": b"", "headers": [], "content_type": "application/json"},
            {"status": 403, "body_sha256": "denied", "body": b"", "headers": [], "content_type": "application/json"},
            {"status": 200, "body_sha256": "owner-b", "body": b"", "headers": [], "content_type": "application/json"},
            {"status": 200, "body_sha256": "owner-b", "body": b"", "headers": [], "content_type": "application/json"},
        ]
        verify_get.side_effect = responses
        first = {"headers": {"Cookie": "a"}, "verification": {}}
        second = {"headers": {"Cookie": "b"}, "verification": {}}
        observations = verify_auth_surfaces(
            "https://app.example/", ["203.0.113.10"], first,
            ["/api/order/1", "/api/order/2"], second,
        )
        self.assertEqual(len(observations), 2)
        self.assertFalse(observations[0]["potential_cross_account_access"])
        self.assertTrue(observations[1]["potential_cross_account_access"])
        self.assertEqual(verify_get.call_count, 4)
        self.assertNotIn("Cookie", json.dumps(observations))

    def test_verify_cookie_only_keeps_attributes_and_not_value(self):
        cookie = verify_cookie_attributes(
            "sessionid=secret-value; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800"
        )
        self.assertEqual(cookie, {
            "name": "sessionid", "secure": False, "http_only": True,
            "same_site": "Lax", "path": "/", "domain": "", "deleted": False,
        })
        self.assertNotIn("secret-value", json.dumps(cookie))

    def test_verify_rejects_query_and_state_changing_paths(self):
        self.assertEqual(
            verify_exact_path("https://app.example/", "/account"),
            "https://app.example/account",
        )
        for path in ("/search?q=test", "/checkout", "/logout", "https://evil.example/"):
            with self.assertRaises(ValueError):
                verify_exact_path("https://app.example/", path)

    def test_auth_profile_is_private_and_rejects_wrong_origin(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "auth.json"
            path.write_text(json.dumps({
                "name": "QA user", "environment": "test",
                "headers": {"Cookie": "session=top-secret"},
                "validation": {
                    "url": "https://app.example/account", "status": 200,
                    "body_contains": "Account", "body_not_contains": "Sign in",
                },
            }))
            os.chmod(path, 0o600)
            profile = load_auth_profile(path, "https://app.example/")
            self.assertEqual(profile["headers"], {"Cookie": "session=top-secret"})
            self.assertNotIn("Cookie", {
                "profile": profile["name"], "headers": sorted(profile["headers"]),
            })
            with self.assertRaises(ValueError):
                load_auth_profile(path, "https://other.example/")

    def test_auth_profile_rejects_group_readable_credentials(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "auth.json"
            path.write_text(json.dumps({
                "environment": "test", "headers": {"Cookie": "x"},
                "validation": {
                    "url": "https://app.example/account", "status": 200,
                    "body_contains": "Account",
                },
            }))
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                load_auth_profile(path, "https://app.example/")

    def test_authorized_www_redirect_is_canonicalized(self):
        pages = {
            "https://plexicus.ai/": {"status": 301, "location": "https://www.plexicus.ai/"},
            "https://www.plexicus.ai/": {"status": 200, "location": None},
        }

        def fetch(url, timeout):
            self.assertEqual(timeout, 8)
            return b"", pages[url]

        target, redirects = canonical_redirect_target(
            "https://plexicus.ai/", fetch=fetch, validate_target=lambda value: value
        )
        self.assertEqual(target, "https://www.plexicus.ai/")
        self.assertEqual(redirects, ["https://www.plexicus.ai/"])

    def test_redirect_to_unrelated_host_or_http_downgrade_is_rejected(self):
        for location in ("https://evil.example/", "http://plexicus.ai/"):
            def fetch(url, timeout):
                return b"", {"status": 302, "location": location}

            with self.assertRaises(ValueError):
                canonical_redirect_target(
                    "https://plexicus.ai/", fetch=fetch, validate_target=lambda value: value
                )

    def test_target_must_resolve_only_to_public_addresses(self):
        public = {
            "addresses": ["203.0.113.10"], "excluded_addresses": [], "dns_error": None,
        }
        with patch("srfc.lab.resolve_host", return_value=public):
            self.assertEqual(external_target("https://example.com/app?view=1"),
                             "https://example.com/app?view=1")
        with patch("srfc.lab.resolve_host", return_value={
            "addresses": [], "excluded_addresses": [{"address": "127.0.0.1"}], "dns_error": None,
        }):
            with self.assertRaises(ValueError):
                external_target("https://localhost/")

    def test_external_alerts_keep_only_the_authorized_origin(self):
        alert = sanitized_alert({
            "pluginId": "40018", "confidence": "Low", "risk": "High", "method": "GET",
            "url": "https://app.example/rest?q=payload",
        }, {"40018": "SQL injection"}, allow_other=True, allowed_host="app.example",
            fallback_url="https://app.example/")
        self.assertEqual(alert["request"]["url"], "https://app.example/rest?q=%5Bredacted%5D")
        self.assertIsNone(sanitized_alert({
            "pluginId": "40018", "confidence": "Low", "risk": "High",
            "url": "http://app.example:8080/rest?q=payload",
        }, {"40018": "SQL injection"}, allow_other=True, allowed_host="app.example",
            allowed_origin=("https", "app.example", 443)))
        self.assertIsNone(sanitized_alert({
            "pluginId": "40018", "confidence": "Low", "risk": "High",
            "url": "https://other.example/rest?q=payload",
        }, {"40018": "SQL injection"}, allow_other=True, allowed_host="app.example"))

    def test_external_dast_requires_authorization(self):
        with self.assertRaises(SystemExit):
            main(["zap", "https://example.com"])

    def test_external_report_shows_the_target_not_juice_shop(self):
        report = {
            "schema_version": 1, "finished_at": "2026-01-01T00:00:00+00:00",
            "scope": {
                "seeds": ["app.example"], "active": True, "external_dast": True,
                "dast_target": "https://www.app.example/",
                "requested_dast_target": "https://app.example/",
            },
            "summary": {"candidates": 0, "hosts_with_public_addresses": 0,
                        "open_tcp_endpoints": 0, "tcp_endpoints_checked": 0},
            "assets": [], "warnings": [], "limitations": [], "sources": [], "deferred_candidates": [],
            "web": {"sites": [], "javascript": True},
            "dast": {
                "status": "partial", "target": "https://www.app.example/", "alerts": [],
            },
        }
        html = render_html(report)
        self.assertIn("Authorized DAST", html)
        self.assertIn("https://app.example/", html)
        self.assertIn("https://www.app.example/", html)
        self.assertNotIn("Isolated local Juice Shop only", html)


class ReportTests(unittest.TestCase):
    def test_verify_report_shows_reproduced_findings_without_secrets(self):
        report = {
            "schema_version": 1, "finished_at": "2026-01-01T00:00:00+00:00",
            "scope": {
                "seeds": ["app.example"], "active": True, "verification": True,
                "paths": ["https://app.example/"],
            },
            "summary": {
                "candidates": 0, "hosts_with_public_addresses": 1,
                "open_tcp_endpoints": 0, "tcp_endpoints_checked": 0,
            },
            "assets": [], "warnings": [], "limitations": [], "sources": [],
            "deferred_candidates": [], "ip_inventory": [], "dns_records": [],
            "verification": {
                "status": "completed",
                "authentication": {"enabled": False, "headers": []},
                "observations": [{
                    "url": "https://app.example/",
                    "samples": [{"status": 200}],
                    "classification": {
                        "stable": True, "csp_missing": True,
                        "cookies_without_secure": [{"name": "sessionid"}],
                    },
                }],
            },
        }
        html = render_html(report)
        self.assertIn("Manual verification", html)
        self.assertIn("CSP missing and no meta policy", html)
        self.assertIn("Cookie sessionid lacks Secure", html)
        self.assertNotIn("secret-value", html)

    @patch("srfc.lab.api")
    def test_passive_alerts_group_repeated_urls_by_cookie(self, api):
        api.return_value = {"alerts": [
            {"pluginId": "10011", "alert": "Cookie Without Secure Flag", "param": "sessionid",
             "risk": "Low", "confidence": "Medium", "url": "https://app.example/one"},
            {"pluginId": "10011", "alert": "Cookie Without Secure Flag", "param": "sessionid",
             "risk": "Low", "confidence": "Medium", "url": "https://app.example/two"},
        ]}
        alerts, omitted = collect_alerts(
            "container", "key", {}, allow_other=True, target="https://app.example/"
        )
        self.assertEqual(omitted, 0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["occurrences"], 2)
        self.assertEqual(alerts[0]["affected_urls"], [
            "https://app.example/one", "https://app.example/two",
        ])

    def test_lab_report_does_not_promote_scanner_alerts(self):
        alert = sanitized_alert({
            "pluginId": "40018", "confidence": "Confirmed", "risk": "High",
            "url": "http://juice.lab:3000/rest/products/search?q=' OR 1=1--",
            "attack": "' OR 1=1--", "evidence": "sqlite error",
        }, {"40018": "SQL injection"})
        self.assertEqual(alert["classification"], "unverified_scanner_alert")
        self.assertNotIn("Confirmed", alert["confidence"])
        self.assertNotIn("OR 1=1", json.dumps(alert))
        self.assertIn("parameterized", alert["remediation"])
        self.assertFalse(alert["autoremediation"]["enabled"])
        other = sanitized_alert({
            "pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set",
            "confidence": "Medium", "risk": "Medium", "method": "GET",
            "url": "http://juice.lab:3000/#/score-board", "attack": "flag{secret}", "evidence": "password",
        }, {}, allow_other=True)
        self.assertEqual(other["name"], "Content Security Policy (CSP) Header Not Set")
        self.assertNotIn("flag", json.dumps(other))
        self.assertNotIn("password", json.dumps(other))
        self.assertIsNone(sanitized_alert({
            "pluginId": "6", "risk": "High", "confidence": "Low", "url": "http://evil.test/",
        }, {"6": "Path traversal"}, allow_other=True))
        report = {
            "schema_version": 1, "finished_at": "2026-01-01T00:00:00+00:00",
            "scope": {"seeds": ["juice.lab"], "active": True, "lab": True},
            "summary": {"candidates": 0, "hosts_with_public_addresses": 0,
                        "open_tcp_endpoints": 0, "tcp_endpoints_checked": 0},
            "assets": [], "warnings": [], "limitations": ["Scanner alerts are unverified."],
            "sources": [], "deferred_candidates": [], "web": {"sites": [], "javascript": False},
            "dast": {"status": "completed", "alerts": [alert]},
        }
        html = render_html(report)
        self.assertIn("Unverified scanner alert", html)
        self.assertIn("Isolated local lab", html)
        self.assertIn("ACTION / REMEDIATION", html)
        self.assertIn("Suggested fix", html)
        self.assertNotIn("OR 1=1", html)
