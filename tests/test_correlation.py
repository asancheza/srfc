import json
import unittest

from srfc.compare import compare_reports
from srfc.coverage import prioritize_findings, summarize_coverage
from srfc.cve import correlate_software, package_query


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


if __name__ == "__main__":
    unittest.main()
