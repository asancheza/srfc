import json
import urllib.parse
import urllib.request

from . import __version__


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
MAX_CVES_PER_QUERY = 100


def _fetch_json(url, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": f"srfc/{__version__} risk-feeds"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Risk feed response exceeded 4 MiB")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Risk feed returned an unexpected response")
    return data


def fetch_kev(timeout=20, loader=_fetch_json):
    data = loader(KEV_URL, timeout)
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("CISA KEV response omitted its vulnerability list")
    known = {}
    for item in vulnerabilities:
        if not isinstance(item, dict) or not isinstance(item.get("cveID"), str):
            continue
        known[item["cveID"]] = {
            "known_exploited": True,
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "required_action": item.get("requiredAction"),
            "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
        }
    return {
        "title": data.get("title", "CISA Known Exploited Vulnerabilities"),
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "source": KEV_URL,
        "vulnerabilities": known,
    }


def fetch_epss(cve_ids, timeout=20, loader=_fetch_json):
    result = {}
    clean = sorted({
        cve for cve in cve_ids
        if isinstance(cve, str) and cve.startswith("CVE-")
    })
    for offset in range(0, len(clean), MAX_CVES_PER_QUERY):
        batch = clean[offset:offset + MAX_CVES_PER_QUERY]
        url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(batch)})
        data = loader(url, timeout)
        rows = data.get("data")
        if not isinstance(rows, list):
            raise ValueError("EPSS response omitted its data list")
        for row in rows:
            identifier = row.get("cve")
            if identifier in batch:
                try:
                    result[identifier] = {
                        "score": float(row.get("epss")),
                        "percentile": float(row.get("percentile")),
                        "date": row.get("date"),
                    }
                except (TypeError, ValueError):
                    continue
    return result


def enrich_findings(report, timeout=20, kev_loader=fetch_kev, epss_loader=fetch_epss):
    cves = set()
    for package in report.get("vulnerabilities", []):
        for finding in package.get("vulnerabilities", []):
            cves.update(finding.get("cves") or [])
            if (finding.get("id") or "").startswith("CVE-"):
                cves.add(finding["id"])
    cves = sorted(cves)
    kev = kev_loader(timeout)
    epss = epss_loader(cves, timeout) if cves else {}
    for package in report.get("vulnerabilities", []):
        for finding in package.get("vulnerabilities", []):
            identifiers = set(finding.get("cves") or [])
            if (finding.get("id") or "").startswith("CVE-"):
                identifiers.add(finding["id"])
            finding["threat_intelligence"] = {
                "epss": max(
                    (epss.get(identifier, {}) for identifier in identifiers),
                    key=lambda item: item.get("score", -1),
                    default={},
                ),
                "cisa_kev": next(
                    (kev["vulnerabilities"][identifier] for identifier in sorted(identifiers)
                     if identifier in kev["vulnerabilities"]),
                    {"known_exploited": False},
                ),
            }
            ti = finding["threat_intelligence"]
            score = ti["epss"].get("score")
            finding["risk_signals"] = {
                "known_exploited": ti["cisa_kev"]["known_exploited"],
                "epss": score,
                "epss_percentile": ti["epss"].get("percentile"),
                "server_component": finding.get("applicability") == "server_component_candidate",
            }
    report.setdefault("risk_feeds", {})
    report["risk_feeds"] = {
        "kev": {
            "source": kev["source"],
            "catalog_version": kev.get("catalog_version"),
            "date_released": kev.get("date_released"),
        },
        "epss": {
            "source": EPSS_URL,
            "cves_requested": len(cves),
            "cves_matched": len(epss),
        },
    }
    report.setdefault("sources", []).extend([
        {"type": "cisa_kev", "status": "ok", "url": KEV_URL},
        {"type": "first_epss", "status": "ok", "url": EPSS_URL},
    ])
    return report


def prioritize_cves(report):
    for package in report.get("vulnerabilities", []):
        for finding in package.get("vulnerabilities", []):
            severity = finding.get("severity", "Unknown")
            severity_base = {
                "Critical": 70, "High": 55, "Medium": 35, "Low": 15, "Unknown": 5,
            }.get(severity, 5)
            signals = finding.get("risk_signals") or {}
            epss = float(signals.get("epss") or 0)
            kev = 25 if signals.get("known_exploited") else 0
            server = 10 if signals.get("server_component") else 0
            confidence = 5 if finding.get("classification") == "package_version_match" else 0
            finding["priority_score"] = round(min(100, severity_base + epss * 30 + kev + server + confidence), 1)
    return report
