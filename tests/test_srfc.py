import argparse
import contextlib
import io
import json
import socket
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from srfc import core
from srfc.cli import main, parse_ports


def resolved(host, sources):
    return {
        "host": host, "sources": sources, "addresses": ["8.8.8.8"],
        "excluded_addresses": [], "dns_error": None, "checks": [],
    }


def make_report(**overrides):
    options = dict(
        active=False, include_discovered=False, ports=[80, 443],
        tls_ports={443, 8443}, timeout=1, workers=2,
        max_hosts=100, use_ct=True, labels=[],
    )
    options.update(overrides)
    return core.inventory(["example.com"], **options)


class ScopeTests(unittest.TestCase):
    def test_domain_normalization_and_scope(self):
        self.assertEqual(core.normalize_host("EXAMPLE.COM."), "example.com")
        self.assertEqual(core.normalize_host("münich.example"), "xn--mnich-kva.example")
        self.assertTrue(core.in_scope("api.example.com", ["example.com"]))
        for value in ["evil-example.com", "example.com.attacker.test"]:
            self.assertFalse(core.in_scope(value, ["example.com"]))
        for value in ["https://example.com", "*.example.com", "10.0.0.0/8",
                      "-bad.example.com", "foo..com", "999.999.999.999"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                core.normalize_host(value)

    @patch("srfc.core.urllib.request.urlopen")
    def test_certificate_discovery_filters_scope_and_wildcards(self, urlopen):
        response = urlopen.return_value.__enter__.return_value
        response.read.return_value = json.dumps([
            {"name_value": "api.example.com\n*.example.com\noutside.test"},
            {"name_value": "evil-example.com\nexample.com.attacker.test\nAPI.EXAMPLE.COM"},
        ]).encode()
        self.assertEqual(core.certificate_names("example.com", 1), ["api.example.com"])

    @patch("srfc.core.urllib.request.urlopen")
    def test_oversized_source_is_not_silently_truncated(self, urlopen):
        urlopen.return_value.__enter__.return_value.read.return_value = b"x" * (core.SOURCE_LIMIT + 1)
        with self.assertRaisesRegex(ValueError, "exceeded"):
            core.certificate_names("example.com", 1)

    @patch("srfc.core.socket.create_connection")
    def test_nonpublic_connections_blocked(self, connect):
        for address in ["127.0.0.1", "10.0.0.1", "::1", "169.254.169.254",
                        "192.0.2.1", "::ffff:127.0.0.1", "224.0.0.1",
                        "ff02::1", "fec0::1"]:
            with self.subTest(address=address), self.assertRaises(ValueError):
                core.dial(address, 80, 1)
        connect.assert_not_called()

    @patch("srfc.core.socket.getaddrinfo")
    def test_dns_filters_mixed_public_private_answers(self, getaddrinfo):
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        asset = core.resolve_host("example.com", ["input"])
        self.assertEqual(asset["addresses"], ["8.8.8.8"])
        self.assertEqual(asset["excluded_addresses"][0]["address"], "127.0.0.1")


class InventoryTests(unittest.TestCase):
    @patch("srfc.core.inspect_port")
    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["api.example.com"])
    def test_discovery_does_not_connect_to_targets(self, ct, resolve, inspect):
        report = make_report()
        self.assertEqual([a["host"] for a in report["assets"]],
                         ["example.com", "api.example.com"])
        inspect.assert_not_called()
        self.assertTrue(all(a["active_check_status"] == "disabled" for a in report["assets"]))

    @patch("srfc.core.inspect_port")
    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["api.example.com"])
    def test_discovered_active_targets_require_opt_in(self, ct, resolve, inspect):
        inspect.side_effect = lambda host, address, port, *_: {
            "address": address, "port": port, "state": "open", "error": None
        }
        report = make_report(active=True)
        self.assertEqual(inspect.call_count, 2)
        self.assertEqual(report["assets"][1]["checks"], [])
        self.assertEqual(report["assets"][1]["active_check_status"],
                         "not_authorized_for_discovery")
        inspect.reset_mock()
        report = make_report(active=True, include_discovered=True)
        self.assertEqual(inspect.call_count, 4)
        self.assertEqual(report["summary"]["open_tcp_endpoints"], 4)

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", side_effect=TimeoutError("source timed out"))
    def test_source_failure_keeps_seed_and_reports_partial_result(self, ct, resolve):
        report = make_report()
        self.assertEqual(report["sources"][0]["status"], "error")
        self.assertIn("source timed out", report["warnings"][0])
        self.assertEqual(report["assets"][0]["host"], "example.com")

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["z.example.com", "a.example.com"])
    def test_limit_is_reported_and_seeds_take_priority(self, ct, resolve):
        report = make_report(max_hosts=1)
        self.assertEqual(report["summary"]["candidates"], 3)
        self.assertEqual([a["host"] for a in report["assets"]], ["example.com"])
        self.assertIn("Host limit reached", report["warnings"][0])
        self.assertEqual(report["summary"]["deferred_hosts"], 2)
        self.assertEqual(report["deferred_candidates"], [
            {"host": "a.example.com", "sources": ["certificate_transparency"], "reason": "host_limit"},
            {"host": "z.example.com", "sources": ["certificate_transparency"], "reason": "host_limit"},
        ])

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names")
    def test_wordlist_discovery_without_certificate_source(self, ct, resolve):
        report = make_report(use_ct=False, labels=["api", "www"])
        ct.assert_not_called()
        self.assertEqual([a["host"] for a in report["assets"]],
                         ["example.com", "api.example.com", "www.example.com"])


class ProbeTests(unittest.TestCase):
    def test_service_versions_are_remote_claims_not_verified_findings(self):
        evidence = core.service_evidence({"http": {
            "scheme": "https", "status": 200,
            "headers": [
                {"name": "Server", "value": "Apache/2.4.62 (Unix) OpenSSL/3.0.15"},
                {"name": "X-Powered-By", "value": "PHP/8.3.12"},
                {"name": "X-Unrelated", "value": "ignored/1.0"},
            ],
        }})
        self.assertEqual(evidence["protocol"], "https")
        self.assertEqual(
            [(p["product"], p["version"]) for p in evidence["software"]],
            [("Apache", "2.4.62"), ("OpenSSL", "3.0.15"), ("PHP", "8.3.12")],
        )
        self.assertTrue(all(
            p["confidence"] == "unverified_remote_claim" for p in evidence["software"]
        ))

    def test_product_without_version_is_not_given_a_guessed_version(self):
        evidence = core.service_evidence({"http": {
            "scheme": "http", "status": 200,
            "headers": [{"name": "Server", "value": "nginx"}],
        }})
        self.assertEqual(evidence["software"][0]["product"], "nginx")
        self.assertIsNone(evidence["software"][0]["version"])

    def test_ssh_greeting_identifies_claim_without_guessing_os(self):
        evidence = core.service_evidence({"banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"})
        self.assertEqual(evidence["protocol"], "ssh")
        self.assertEqual(evidence["protocol_version"], "2.0")
        self.assertEqual(evidence["software"][0]["version"], "9.6p1")
        self.assertNotIn("os", evidence)
        self.assertEqual(core.service_evidence({"banner": "unknown"}),
                         {"protocol": None, "software": []})

    @patch("srfc.core.dial", side_effect=TimeoutError)
    def test_timeout_is_not_reported_as_closed(self, dial):
        self.assertEqual(core.inspect_port("example.com", "8.8.8.8", 80, 1, {443})["state"],
                         "no_response")

    @patch("srfc.core.dial")
    def test_http_uses_pinned_address_and_does_not_follow_redirect(self, dial):
        response = (
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/private\r\n"
            b"Set-Cookie: secret=value\r\nServer: example/1.0\r\nContent-Length: 0\r\n\r\n"
        )
        dial.return_value.makefile.return_value = io.BytesIO(response)
        result = core.inspect_http("example.com", "8.8.8.8", 80, 1, False)
        dial.assert_called_once_with("8.8.8.8", 80, 1)
        self.assertEqual(result["status"], 302)
        self.assertNotIn("set-cookie", [h["name"].lower() for h in result["headers"]])
        request = dial.return_value.sendall.call_args[0][0]
        self.assertIn(b"HEAD / HTTP/1.1", request)
        self.assertIn(b"Host: example.com", request)

    @patch("srfc.core.ssl.create_default_context")
    @patch("srfc.core.dial")
    def test_tls_failure_is_visible_without_disabling_verification(self, dial, context):
        context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("expired")
        result = core.inspect_http("example.com", "8.8.8.8", 443, 1, True)
        self.assertIn("SSLCertVerificationError", result["error"])
        context.return_value.wrap_socket.assert_called_once_with(
            dial.return_value, server_hostname="example.com"
        )
        dial.return_value.close.assert_called_once()


class CLITests(unittest.TestCase):
    @patch("srfc.cli.inventory")
    def test_version_does_not_start_discovery(self, inventory):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            with self.assertRaises(SystemExit) as exc:
                main(["--version"])
        self.assertEqual(exc.exception.code, 0)
        self.assertEqual(stdout.getvalue().strip(), "srfc 0.1.0")
        inventory.assert_not_called()

    @patch("srfc.cli.inventory")
    def test_active_requires_authorization_before_network_work(self, inventory):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            main(["example.com", "--active"])
        self.assertEqual(exc.exception.code, 2)
        inventory.assert_not_called()

    @patch("srfc.cli.inventory")
    def test_invalid_inputs_rejected_before_network_work(self, inventory):
        for arguments in [
            ["example.com", "--timeout", "nan"],
            ["example.com", "--workers", "0"],
            ["example.com", "--max-hosts", "0"],
            ["example.com", "--include-discovered"],
            ["https://example.com"],
        ]:
            with self.subTest(arguments=arguments):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main(arguments)
        inventory.assert_not_called()

    def test_ports_validate_and_deduplicate(self):
        self.assertEqual(parse_ports("443,80,80,8000-8002"), [80, 443, 8000, 8001, 8002])
        for value in ["0", "65536", "80-2", "", "80,,443", "1-2-3"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_ports(value)

    @patch("srfc.cli.inventory")
    def test_overlong_wordlist_combination_is_rejected_before_discovery(self, inventory):
        seed = ".".join(["a" * 60] * 4)
        with tempfile.TemporaryDirectory() as temporary:
            wordlist = Path(temporary) / "labels.txt"
            wordlist.write_text("b" * 63)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                main([seed, "--wordlist", str(wordlist)])
            self.assertEqual(exc.exception.code, 2)
        inventory.assert_not_called()

    @patch("srfc.core.inspect_port")
    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["api.example.com"])
    def test_cli_writes_both_reports_and_escapes_remote_data(self, ct, resolve, inspect):
        inspect.return_value = {
            "address": "8.8.8.8", "port": 80, "state": "open", "error": None,
            "banner": '<script>alert("remote")</script>',
        }
        with tempfile.TemporaryDirectory() as temporary:
            arguments = [
                "example.com", "--active", "--authorized", "--include-discovered",
                "--ports", "80", "--no-enrich", "-o", temporary,
            ]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(arguments), 0)
            report = json.loads((Path(temporary) / "report.json").read_text())
            document = (Path(temporary) / "report.html").read_text()
            self.assertEqual(report["summary"]["open_tcp_endpoints"], 2)
            self.assertNotIn("<script>", document)
            self.assertIn("&lt;script&gt;", document)
            self.assertIn("Content-Security-Policy", document)
            self.assertEqual((Path(temporary) / "report.json").stat().st_mode & 0o777, 0o600)

    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", side_effect=TimeoutError("unavailable"))
    def test_cli_returns_partial_status_and_saves_report(self, ct, resolve):
        with tempfile.TemporaryDirectory() as temporary:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(main(["example.com", "--no-enrich", "-o", temporary]), 2)
            self.assertTrue((Path(temporary) / "report.json").exists())
            self.assertIn("unavailable", stderr.getvalue())


class IntegrationTests(unittest.TestCase):
    def test_discovery_to_reports_with_real_local_http_and_no_external_traffic(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            server_version = "Fixture/1.2.3"
            sys_version = ""

            def do_HEAD(self):
                requests.append((self.command, self.path, self.headers["Host"]))
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/outside-scope")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        connect = socket.create_connection

        def local_connection(address, timeout):
            self.assertEqual(address, ("8.8.8.8", 80))
            return connect(server.server_address, timeout=timeout)

        try:
            with tempfile.TemporaryDirectory() as temporary:
                with (
                    patch("srfc.core.certificate_names", return_value=["api.example.com"]),
                    patch("srfc.core.resolve_host", side_effect=resolved),
                    patch("srfc.core.socket.create_connection", side_effect=local_connection),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    status = main([
                        "example.com", "--active", "--authorized", "--include-discovered",
                        "--ports", "80", "--no-enrich", "-o", temporary,
                    ])
                self.assertEqual(status, 0)
                report = json.loads((Path(temporary) / "report.json").read_text())
                self.assertEqual(report["summary"]["open_tcp_endpoints"], 2)
                self.assertCountEqual(
                    requests,
                    [("HEAD", "/", "example.com"), ("HEAD", "/", "api.example.com")],
                )
                for asset in report["assets"]:
                    check = asset["checks"][0]
                    self.assertEqual(check["http"]["status"], 302)
                    self.assertEqual(check["service"]["protocol"], "http")
                    self.assertEqual(check["service"]["software"][0]["product"], "Fixture")
                    self.assertEqual(check["service"]["software"][0]["version"], "1.2.3")
                document = (Path(temporary) / "report.html").read_text()
                self.assertIn("Fixture 1.2.3", document)
                self.assertIn("unverified", document)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
