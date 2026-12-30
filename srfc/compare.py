import hashlib


def endpoint_id(check):
    return (
        check.get("address"),
        check.get("port"),
        check.get("transport", "tcp"),
    )


def alert_id(alert):
    request = alert.get("request") or {}
    return (
        alert.get("rule_id"),
        request.get("method"),
        request.get("url"),
        alert.get("parameter", ""),
    )


def cve_id(item):
    vulnerability = item.get("vulnerabilities") or []
    return {
        finding.get("id")
        for finding in vulnerability
        if finding.get("id")
    }


def snapshot(report):
    assets = {
        asset.get("host"): {
            "addresses": set(asset.get("addresses", [])),
            "endpoints": {
                endpoint_id(check): (
                    check.get("state"),
                    check.get("service", {}).get("protocol"),
                )
                for check in asset.get("checks", [])
            },
        }
        for asset in report.get("assets", [])
        if asset.get("host") and asset.get("addresses")
    }
    alerts = {
        alert_id(alert): alert
        for alert in (report.get("dast") or {}).get("alerts", [])
    }
    cves = set()
    for item in report.get("vulnerabilities", []):
        cves.update(cve_id(item))
    return {"assets": assets, "alerts": alerts, "cves": cves}


def _classify(old, new):
    return {
        "new": sorted(new - old, key=str),
        "resolved": sorted(old - new, key=str),
        "unchanged": sorted(old & new, key=str),
    }


def compare_reports(old_report, new_report):
    old = snapshot(old_report)
    new = snapshot(new_report)
    old_assets = set(old["assets"])
    new_assets = set(new["assets"])
    old_endpoints = {
        (host, *endpoint, evidence)
        for host, asset in old["assets"].items()
        for endpoint, evidence in asset["endpoints"].items()
    }
    new_endpoints = {
        (host, *endpoint, evidence)
        for host, asset in new["assets"].items()
        for endpoint, evidence in asset["endpoints"].items()
    }
    old_alerts = set(old["alerts"])
    new_alerts = set(new["alerts"])
    return {
        "schema_version": 1,
        "old_finished_at": old_report.get("finished_at"),
        "new_finished_at": new_report.get("finished_at"),
        "assets": _classify(old_assets, new_assets),
        "endpoints": _classify(old_endpoints, new_endpoints),
        "findings": _classify(old_alerts, new_alerts),
        "cves": _classify(old["cves"], new["cves"]),
        "finding_changes": [
            {
                "identity": identity,
                "old_status": old["alerts"][identity].get("finding_status"),
                "new_status": new["alerts"][identity].get("finding_status"),
                "old_priority": old["alerts"][identity].get("priority_score"),
                "new_priority": new["alerts"][identity].get("priority_score"),
            }
            for identity in sorted(old_alerts & new_alerts, key=str)
            if (
                old["alerts"][identity].get("finding_status"),
                old["alerts"][identity].get("priority_score"),
            ) != (
                new["alerts"][identity].get("finding_status"),
                new["alerts"][identity].get("priority_score"),
            )
        ],
    }
