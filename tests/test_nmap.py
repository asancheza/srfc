import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from srfc.cli import main
from srfc.nmap import NmapError, enrich_services, find_nmap, inspect_services, parse_xml
from srfc.report import render_html
from test_srfc import make_report, resolved


XML = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.99">
  <host><status state="up"/><address addr="8.8.8.8" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack"/>
      <service name="http" product="nginx" version="1.24.0"
               extrainfo="example &amp; fixture" method="probed" conf="10">
        <cpe>cpe:/a:nginx:nginx:1.24.0</cpe>
      </service>
    </port></ports>
  </host>
  <runstats><finished exit="success"/></runstats>
</nmaprun>"""


def result():
    return {
        **parse_xml(XML, "8.8.8.8", [80]),
        "command": ["nmap", "-sT", "-sV", "8.8.8.8"],
        "diagnostic": "", "diagnostic_truncated": False,
    }


def open_port(host, address, port, *_):
    return {
        "address": address, "port": port, "state": "open", "error": None,
        "service": {"protocol": None, "software": []},
        "http": {"scheme": "http", "status": 200, "headers": [
            {"name": "Server", "value": "native-fixture/1.0"},
        ]},
    }


class NmapTests(unittest.TestCase):
    @patch("srfc.cli.inventory")
    def test_nmap_requires_authorization_and_an_installed_binary_before_discovery(self, inventory):
        for arguments in [
            ["example.com", "--nmap"],
            ["example.com", "--nmap", "--active"],
            ["example.com", "--nmap", "--active", "--authorized", "--nmap-timeout", "nan"],
        ]:
            with self.subTest(arguments=arguments):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    main(arguments)
                self.assertEqual(exc.exception.code, 2)
        with patch("srfc.nmap.shutil.which", return_value=None):
            with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                main(["example.com", "--nmap", "--active", "--authorized"])
            self.assertIn("Nmap is not installed", stderr.getvalue())
        inventory.assert_not_called()

    @patch("srfc.nmap.subprocess.run")
    def test_process_receives_only_numeric_ipv6_and_explicit_ports(self, run):
        xml = XML.replace(b'8.8.8.8" addrtype="ipv4"', b'2001:4860:4860::8888" addrtype="ipv6"')

        def execute(command, **kwargs):
            kwargs["stdout"].write(xml)
            return subprocess.CompletedProcess(command, 0)

        run.side_effect = execute
        evidence = inspect_services("/usr/bin/nmap", "2001:4860:4860::8888", [80], 10)
        command = run.call_args.args[0]
        self.assertEqual(command[-1], "2001:4860:4860::8888")
        self.assertEqual(command[command.index("-p") + 1], "80")
        self.assertTrue({"-6", "-n", "-Pn", "-sT", "-sV", "--unprivileged"} <= set(command))
        self.assertNotIn("-A", command)
        self.assertNotIn("--script", command)
        self.assertFalse(run.call_args.kwargs.get("shell", False))
        self.assertEqual(run.call_args.kwargs["timeout"], 15)
        self.assertEqual(evidence["services"][80]["cpe"], ["cpe:/a:nginx:nginx:1.24.0"])
        run.reset_mock()
        for address in ["127.0.0.1", "10.0.0.1", "::1", "192.0.2.1"]:
            with self.subTest(address=address), self.assertRaises(ValueError):
                inspect_services("/usr/bin/nmap", address, [80], 10)
        run.assert_not_called()

    def test_xml_rejects_malformed_incomplete_and_out_of_scope_results(self):
        for xml in [
            b"<invalid",
            XML.replace(b"8.8.8.8", b"8.8.4.4"),
            XML.replace(b'portid="80"', b'portid="22"'),
            XML.replace(b'protocol="tcp"', b'protocol="udp"'),
            XML.replace(b'exit="success"', b'exit="error"'),
            XML.replace(b"<host>", b"<missing>").replace(b"</host>", b"</missing>"),
        ]:
            with self.subTest(xml=xml), self.assertRaises(NmapError):
                parse_xml(xml, "8.8.8.8", [80])

    @patch("srfc.core.inspect_port", side_effect=open_port)
    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.core.certificate_names", return_value=["api.example.com"])
    @patch("srfc.nmap.inspect_services", side_effect=lambda *_: result())
    def test_shared_ips_are_deduplicated_and_only_existing_authorized_open_checks_enriched(
        self, inspect, ct, resolve, probe,
    ):
        report = make_report(active=True, include_discovered=True, ports=[80])
        report["dns_records"] = [{"host": "example.com", "query_type": "A", "records": [
            {"type": 1, "ttl": 300, "data": "8.8.4.4"},
        ]}]
        enrich_services(report, "/usr/bin/nmap", 30)
        inspect.assert_called_once_with("/usr/bin/nmap", "8.8.8.8", [80], 30)
        for asset in report["assets"]:
            check = asset["checks"][0]
            self.assertEqual(check["service"]["protocol"], "http")
            self.assertEqual(check["service"]["software"][0]["version"], "1.24.0")
            self.assertEqual(check["service"]["software"][0]["confidence"],
                             "unverified_service_fingerprint")
            self.assertEqual(check["nmap"]["service"]["method"], "probed")
        html = render_html(report)
        self.assertIn("nginx 1.24.0", html)
        self.assertIn("Nmap: ok / open / http / example &amp; fixture", html)
        self.assertEqual(report["nmap"]["status"], "ok")
        inspect.reset_mock()
        report["scope"]["include_discovered"] = False
        report["assets"][0]["checks"][0]["state"] = "closed"
        enrich_services(report, "/usr/bin/nmap", 30)
        inspect.assert_not_called()
        self.assertEqual(report["nmap"]["status"], "not_run")

    @patch("srfc.core.inspect_port", side_effect=open_port)
    @patch("srfc.core.resolve_host", side_effect=resolved)
    def test_failed_or_missing_identification_is_partial_without_erasing_tcp_evidence(self, resolve, probe):
        for failure in [
            subprocess.TimeoutExpired(["nmap"], 5),
            NmapError("Nmap exited with status 1"),
            NmapError("Invalid Nmap XML"),
        ]:
            with self.subTest(failure=failure):
                report = make_report(active=True, ports=[80], use_ct=False)
                with patch("srfc.nmap.inspect_services", side_effect=failure):
                    enrich_services(report, "/usr/bin/nmap", 30)
                self.assertEqual(report["nmap"]["status"], "partial")
                check = report["assets"][0]["checks"][0]
                self.assertEqual(check["state"], "open")
                self.assertEqual(check["nmap"]["status"], "error")
                self.assertTrue(report["warnings"])
        report = make_report(active=True, ports=[80], use_ct=False)
        evidence = result()
        evidence["services"] = {}
        with patch("srfc.nmap.inspect_services", return_value=evidence):
            enrich_services(report, "/usr/bin/nmap", 30)
        self.assertEqual(report["assets"][0]["checks"][0]["nmap"]["status"], "not_reported")
        self.assertEqual(report["nmap"]["status"], "partial")

    @patch("srfc.core.inspect_port", side_effect=open_port)
    @patch("srfc.core.resolve_host", side_effect=resolved)
    def test_port_table_guesses_are_not_promoted_to_detected_software(self, resolve, probe):
        report = make_report(active=True, ports=[80], use_ct=False)
        evidence = result()
        evidence["services"][80]["service"]["method"] = "table"
        with patch("srfc.nmap.inspect_services", return_value=evidence):
            enrich_services(report, "/usr/bin/nmap", 30)
        self.assertEqual(report["assets"][0]["checks"][0]["service"]["software"], [])
        self.assertIsNone(report["assets"][0]["checks"][0]["service"]["protocol"])

    @patch("srfc.core.inspect_port", side_effect=open_port)
    @patch("srfc.core.resolve_host", side_effect=resolved)
    @patch("srfc.cli.find_nmap", return_value="/usr/bin/nmap")
    @patch("srfc.nmap.inspect_services", side_effect=lambda *_: result())
    def test_cli_exports_identification_and_preserves_native_http_evidence(self, inspect, find, resolve, probe):
        with tempfile.TemporaryDirectory() as temporary:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = main([
                    "example.com", "--active", "--authorized", "--nmap", "--no-ct",
                    "--no-enrich", "--ports", "80", "-o", temporary,
                ])
            self.assertEqual(code, 0)
            report = json.loads((Path(temporary) / "report.json").read_text())
            self.assertEqual(report["assets"][0]["checks"][0]["nmap"]["service"]["product"], "nginx")
            self.assertEqual(report["assets"][0]["checks"][0]["http"]["headers"],
                             [{"name": "Server", "value": "native-fixture/1.0"}])
            self.assertIn("nginx 1.24.0", (Path(temporary) / "report.html").read_text())
            self.assertTrue(report["scope"]["nmap_service_detection"])


class NmapIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("nmap"), "Optional Nmap binary is not installed")
    def test_actual_nmap_identifies_an_http_service_on_loopback(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            server_version = "SimpleHTTP/0.6"

            def handle(self):
                # TCP connect probing can reset the connection before sending HTTP.
                with contextlib.suppress(ConnectionResetError):
                    super().handle()

            def do_GET(self):
                requests.append(self.path)
                body = b"<html><title>Local fixture</title></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch("srfc.nmap.public_address", return_value=True):
                evidence = inspect_services(find_nmap(), "127.0.0.1", [server.server_port], 40)
            service = evidence["services"][server.server_port]
            self.assertEqual(service["state"], "open")
            self.assertEqual(service["service"]["name"], "http")
            self.assertEqual(service["service"]["method"], "probed")
            self.assertTrue(service["service"].get("product"))
            self.assertTrue(requests)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
