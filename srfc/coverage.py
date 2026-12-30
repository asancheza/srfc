def summarize_coverage(report):
    assets = report.get("assets", [])
    checks = [check for asset in assets for check in asset.get("checks", [])]
    open_checks = [check for check in checks if check.get("state") == "open"]
    web = report.get("web") or {}
    web_sites = web.get("sites") or []
    dast = report.get("dast") or {}
    verification = report.get("verification") or {}
    active_rule_ids = set((dast.get("engine") or {}).get("rules", {}))
    alerts = dast.get("alerts") or []
    return {
        "network": {
            "hosts_discovered": len(assets),
            "hosts_resolved": sum(bool(asset.get("addresses")) for asset in assets),
            "endpoints_checked": len(checks),
            "endpoints_open": len(open_checks),
            "services_identified": sum(
                bool(
                    (check.get("service") or {}).get("protocol")
                    or (check.get("service") or {}).get("software")
                    or (check.get("nmap") or {}).get("service")
                )
                for check in open_checks
            ),
            "versions_observed": sum(
                bool(
                    any(item.get("version") for item in (check.get("service") or {}).get("software", []))
                    or (check.get("nmap") or {}).get("service", {}).get("version")
                )
                for check in open_checks
            ),
        },
        "web": {
            "requests": sum(site.get("requests", 0) for site in web_sites),
            "pages_observed": sum(len(site.get("pages", [])) for site in web_sites),
            "urls_referenced": sum(len(site.get("referenced_urls", [])) for site in web_sites),
            "forms_observed": sum(
                len(site.get("forms", site.get("logins", []))) for site in web_sites
            ),
            "javascript_endpoints": sum(len(site.get("endpoints", [])) for site in web_sites),
        },
        "dast": {
            "status": dast.get("status", "not_run"),
            "requests": dast.get("requests"),
            "seeded_urls": (dast.get("coverage") or {}).get("seeded_urls", 0),
            "candidate_urls": (dast.get("coverage") or {}).get("candidate_urls", 0),
            "active_rules": len(active_rule_ids),
            "grouped_alerts": len(alerts),
            "active_alerts": sum(alert.get("rule_id") in active_rule_ids for alert in alerts),
            "passive_alerts": sum(alert.get("rule_id") not in active_rule_ids for alert in alerts),
        },
        "verification": {
            "status": verification.get("status", "not_run"),
            "paths": len(verification.get("observations", [])),
            "auth_comparisons": len(verification.get("auth_surface_observations", [])),
            "reproduced_issues": sum(
                bool(
                    (item.get("classification") or {}).get("csp_missing")
                    or (item.get("classification") or {}).get("report_only_without_enforcement")
                    or (item.get("classification") or {}).get("cookies_without_secure")
                )
                for item in verification.get("observations", [])
            ),
        },
        "vulnerability_correlation": {
            "packages_checked": len(report.get("vulnerabilities", [])),
            "cve_matches": sum(
                len(item.get("vulnerabilities", []))
                for item in report.get("vulnerabilities", [])
            ),
        },
    }


def prioritize_findings(report):
    risk_weight = {"Critical": 100, "High": 80, "Medium": 50, "Low": 20, "Informational": 5}
    confidence_weight = {"High": 15, "Medium": 7, "Low": 0, "Unknown": 0}
    dast = report.get("dast") or {}
    for alert in dast.get("alerts", []):
        score = risk_weight.get(alert.get("risk"), 0)
        confidence = confidence_weight.get(alert.get("confidence"), 0)
        occurrences = min(int(alert.get("occurrences") or 1), 10)
        alert["priority_score"] = min(100, score * 0.75 + confidence + min(occurrences, 5))
        alert["finding_status"] = (
            "confirmed_configuration"
            if alert.get("classification") == "verified_observation"
            else "likely"
            if alert.get("confidence") == "High"
            else "unverified"
        )
    return report
