import json
import unittest
import tempfile
from pathlib import Path

from srfc.compare import compare_reports
from srfc.coverage import prioritize_findings, summarize_coverage
from srfc.cve import correlate_software, package_query
from srfc.inventory_import import import_sbom, import_cloud_inventory
from srfc.fingerprint import classify_endpoint
from srfc.normalize import import_nuclei, import_zap, import_snyk, import_blackduck
from srfc.risk import enrich_findings, prioritize_cves


class CorrelationTests(unittest.TestCase):
    def test_ubuntu_openssh_package_version_is_inferred_safely(self):
        query = package_query({
            "product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.18",
        })
        self.assertEqual(query["package"], {"ecosystem": "Ubuntu:22.04", "name": "openssh"})
        self.assertEqual(query["version"], "1:8.9p1-3ubuntu0.18")

    def test_osv_result_is_classified_as_package_match_not_exploit(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, _):
                return json.dumps({
                    "vulns": [{
                        "id": "UBUNTU-CVE-2026-1",
                        "upstream": ["CVE-2026-1"],
                        "details": "Fixture issue.",
                        "severity": [{"type": "Ubuntu", "score": "medium"}],
                        "references": [{"type": "REPORT", "url": "https://ubuntu.com/security/CVE-2026-1"}],
                    }]
                }).encode()

        result = correlate_software(
            {"product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.18"},
            opener=lambda *_args, **_kwargs: Response(),
        )
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["vulnerabilities"][0]["classification"], "package_version_match")
        self.assertIn("requires", result["vulnerabilities"][0]["validation"])

    def test_coverage_and_priorities_are_quantified(self):
        report = {
            "assets": [{
                "host": "example.com", "addresses": ["203.0.113.10"],
                "checks": [{
                    "state": "open", "address": "203.0.113.10", "port": 443,
                    "service": {"protocol": "https", "software": [{"version": "1.2"}]},
                }],
            }],
            "web": {"sites": [{"requests": 4, "pages": [{}], "referenced_urls": ["a"], "forms": [{}], "endpoints": []}]},
            "dast": {
                "status": "completed", "requests": 10,
                "engine": {"rules": {"40018": "SQLi"}},
                "coverage": {"seeded_urls": 3, "candidate_urls": 8},
                "alerts": [{
                    "rule_id": "40018", "risk": "High", "confidence": "High", "occurrences": 2,
                    "classification": "unverified_scanner_alert",
                }],
            },
            "verification": {"status": "not_run"},
            "vulnerabilities": [{"vulnerabilities": [{}]}],
        }
        prioritize_findings(report)
        coverage = summarize_coverage(report)
        self.assertEqual(coverage["network"]["versions_observed"], 1)
        self.assertEqual(coverage["dast"]["active_alerts"], 1)
        self.assertGreater(report["dast"]["alerts"][0]["priority_score"], 70)

    def test_comparison_classifies_new_resolved_and_changed(self):
        old = {
            "finished_at": "2026-01-01",
            "assets": [{
                "host": "example.com", "addresses": ["203.0.113.10"],
                "checks": [{"address": "203.0.113.10", "port": 80, "state": "open"}],
            }],
            "dast": {"alerts": [{
                "rule_id": "10038", "request": {"method": "GET", "url": "https://example.com/"},
                "finding_status": "unverified", "priority_score": 20,
            }]},
        }
        new = {
            "finished_at": "2026-01-02",
            "assets": [{
                "host": "example.com", "addresses": ["203.0.113.10"],
                "checks": [
                    {"address": "203.0.113.10", "port": 80, "state": "closed"},
                    {"address": "203.0.113.10", "port": 443, "state": "open"},
                ],
            }],
            "dast": {"alerts": [{
                "rule_id": "10038", "request": {"method": "GET", "url": "https://example.com/"},
                "finding_status": "likely", "priority_score": 50,
            }]},
        }
        result = compare_reports(old, new)
        self.assertEqual(len(result["findings"]["unchanged"]), 1)
        self.assertEqual(len(result["finding_changes"]), 1)
        self.assertTrue(result["endpoints"]["new"])
        self.assertTrue(result["endpoints"]["resolved"])

    def test_comparison_omits_unresolved_wordlist_candidates(self):
        old = {
            "assets": [
                {"host": "example.com", "addresses": ["203.0.113.10"], "checks": []},
                {"host": "api.example.com", "addresses": [], "checks": []},
            ],
            "dast": {"alerts": []},
        }
        new = {
            "assets": [
                {"host": "example.com", "addresses": ["203.0.113.10"], "checks": []},
                {"host": "api.example.com", "addresses": [], "checks": []},
            ],
            "dast": {"alerts": []},
        }
        result = compare_reports(old, new)
        self.assertEqual(result["assets"]["unchanged"], ["example.com"])

    def test_scanner_findings_are_normalized_and_deduplicated(self):
        nuclei = import_nuclei([{
            "template-id": "csp-missing", "host": "https://app.example",
            "info": {"name": "CSP missing", "severity": "medium"},
        }])
        zap = import_zap({"site": [{
            "name": "https://app.example",
            "alerts": [{"pluginid": "10038", "name": "CSP missing", "risk": "Medium",
                        "instances": [{"uri": "https://app.example/"}]}],
        }]})
        snyk = import_snyk({"vulnerabilities": [{
            "id": "SNYK-1", "title": "Vulnerability", "severity": "high",
            "packageName": "pkg", "version": "1",
        }]})
        blackduck = import_blackduck({"items": [{
            "vulnerabilityId": "CVE-1", "componentName": "pkg", "componentVersionName": "1",
            "name": "Vulnerability", "severity": "HIGH",
        }]})
        self.assertEqual({x["source"] for x in nuclei + zap + snyk + blackduck},
                         {"nuclei", "zap", "snyk", "blackduck"})
        self.assertTrue(all(x["classification"] == "imported_scanner_finding"
                            for x in nuclei + zap + snyk + blackduck))

    def test_imports_cloud_and_cyclonedx_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            cloud = Path(directory) / "cloud.json"
            cloud.write_text(json.dumps({
                "resources": [{"provider": "aws", "id": "arn:aws:ec2:1", "type": "EC2::Instance",
                               "region": "eu-west-1", "public_endpoints": ["example.com"],
                               "image": "nginx:1.27"}],
            }))
            sbom = Path(directory) / "sbom.json"
            sbom.write_text(json.dumps({
                "specVersion": "1.5",
                "components": [{"name": "nginx", "version": "1.27", "type": "application"}],
            }))
            self.assertEqual(import_cloud_inventory(cloud, "aws")[0]["provider"], "aws")
            parsed = import_sbom(sbom)
            self.assertEqual(parsed["format"], "CycloneDX")
            self.assertEqual(parsed["components"][0]["name"], "nginx")

    def test_risk_feeds_raise_priority_only_for_matching_cves(self):
        report = {
            "vulnerabilities": [{
                "vulnerabilities": [{
                    "id": "CVE-TEST-1", "cves": ["CVE-TEST-1"],
                    "severity": "Medium", "classification": "package_version_match",
                }],
            }],
        }

        def kev(_timeout):
            return {
                "title": "fixture", "source": "fixture-kev", "vulnerabilities": {
                    "CVE-TEST-1": {"known_exploited": True},
                },
            }

        def epss(_cves, _timeout):
            return {"CVE-TEST-1": {"score": 0.9, "percentile": 0.99, "date": "2026-01-01"}}

        enrich_findings(report, kev_loader=kev, epss_loader=epss)
        prioritize_cves(report)
        finding = report["vulnerabilities"][0]["vulnerabilities"][0]
        self.assertTrue(finding["risk_signals"]["known_exploited"])
        self.assertEqual(finding["risk_signals"]["epss"], 0.9)
        self.assertGreater(finding["priority_score"], 80)

    def test_fingerprint_marks_weak_tls_cdn_and_certificate_expiry(self):
        detail = classify_endpoint({
            "http": {
                "tls": {
                    "version": "TLSv1.1",
                    "certificate": {
                        "notAfter": "Jan  1 00:00:00 2020 GMT",
                        "subjectAltName": [["DNS", "app.example"]],
                    },
                },
                "headers": [
                    {"name": "Server", "value": "cloudflare"},
                    {"name": "CF-Ray", "value": "fixture"},
                ],
            },
            "service": {"protocol": "https", "software": []},
            "nmap": {},
        })
        self.assertEqual(detail["server_boundary"], "cdn_edge")
        self.assertTrue(any(item["kind"] == "tls_version" and item["risk"] == "high"
                            for item in detail["fingerprint_observations"]))
        self.assertTrue(any(item["kind"] == "certificate_expiry" and item["risk"] == "high"
                            for item in detail["fingerprint_observations"]))


if __name__ == "__main__":
    unittest.main()
