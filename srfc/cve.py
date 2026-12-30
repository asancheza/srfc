import json
import re
import urllib.request
from datetime import datetime, timezone


OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OPENSSH_VERSION = re.compile(
    r"(?P<upstream>[0-9]+\.[0-9]+p[0-9]+).*ubuntu\s+(?P<revision>[0-9]+ubuntu[0-9.]+)",
    re.I,
)


def cvss_score(severity):
    return None


def severity_label(vulnerability):
    severity = [
        str(item.get("score", "")).lower()
        for item in vulnerability.get("severity", [])
        if item.get("type") == "Ubuntu"
    ]
    if severity:
        return severity[0].title()
    scores = []
    for item in vulnerability.get("severity", []):
        if item.get("type") == "CVSS_V3":
            scores.append(item.get("score", ""))
    return "Unknown"


def applicability(product, summary):
    text = str(summary or "").lower().strip()
    if str(product or "").lower() == "openssh":
        if text.startswith("sshd ") or " in sshd " in text or "sshd server" in text:
            return "server_component_candidate"
        if text.startswith(("ssh ", "scp ", "sftp ", "ssh-agent ", "ssh-add ", "ssh-keygen ", "ssh-keysign ")):
            return "client_tool_not_exposed_by_sshd"
        if "ssh in openssh" in text:
            return "client_tool_not_exposed_by_sshd"
    return "component_applicability_requires_review"


def package_query(software):
    product = str(software.get("product") or "").lower()
    version = str(software.get("version") or "")
    if product == "openssh":
        match = OPENSSH_VERSION.search(version)
        if match:
            return {
                "package": {"ecosystem": "Ubuntu:22.04", "name": "openssh"},
                "version": f'1:{match.group("upstream")}-3ubuntu0.{match.group("revision").rsplit(".", 1)[-1]}',
                "display_version": version,
                "os": "Ubuntu 22.04 inferred from 8.9p1 Ubuntu backport revision",
            }
    return None


def query_osv(query, timeout=20, opener=urllib.request.urlopen):
    request = urllib.request.Request(
        OSV_QUERY_URL,
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "srfc/0.1 osv-correlation"},
    )
    with opener(request, timeout=timeout) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("OSV response exceeded 4 MiB")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("vulns", []), list):
        raise ValueError("OSV returned an unexpected response")
    return data


def correlate_software(software, timeout=20, opener=urllib.request.urlopen):
    query = package_query(software)
    if not query:
        return {
            "status": "not_supported",
            "product": software.get("product"),
            "observed_version": software.get("version"),
            "vulnerabilities": [],
            "reason": "No safe ecosystem/package-version mapping is available",
        }
    display_version = query.pop("display_version")
    os_note = query.pop("os")
    data = query_osv(query, timeout, opener)
    findings = []
    for item in data.get("vulns", []):
        identifiers = list(dict.fromkeys(
            [item.get("id", ""), *(item.get("aliases") or []), *(item.get("upstream") or [])]
        ))
        references = [
            reference.get("url")
            for reference in item.get("references", [])
            if reference.get("url")
        ][:6]
        severity = severity_label(item)
        findings.append({
            "id": item.get("id"),
            "cves": [identifier for identifier in identifiers if identifier.startswith("CVE-")],
            "summary": item.get("summary") or (item.get("details") or "").splitlines()[0][:300],
            "severity": severity,
            "cvss": cvss_score(item.get("severity", [])),
            "published": item.get("published"),
            "modified": item.get("modified"),
            "references": references,
            "classification": "package_version_match",
            "applicability": applicability(software.get("product"), item.get("summary") or item.get("details")),
            "validation": "OSV reports the exact source package/version as affected; applicability still requires vendor/runtime review",
        })
    findings.sort(key=lambda item: (
        0 if item["applicability"] == "server_component_candidate" else 1,
        {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}.get(item["severity"], 4),
        item["id"],
    ))
    return {
        "status": "matched" if findings else "no_known_matches",
        "source": OSV_QUERY_URL,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "product": software.get("product"),
        "observed_version": display_version,
        "package_version": query["version"],
        "ecosystem": query["package"]["ecosystem"],
        "os_inference": os_note,
        "vulnerabilities": findings,
    }


def correlate_report(report, timeout=20, opener=urllib.request.urlopen, limit=30):
    results = []
    seen = set()
    errors = []
    for asset in report.get("assets", []):
        for check in asset.get("checks", []):
            if check.get("state") != "open":
                continue
            for software in (check.get("service") or {}).get("software", []):
                identity = (
                    software.get("product"), software.get("version"),
                )
                if identity in seen:
                    continue
                seen.add(identity)
                try:
                    correlation = correlate_software(software, timeout, opener)
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    errors.append(
                        f"OSV correlation failed for {software.get('product') or 'unknown'}: {exc}"
                    )
                    continue
                if correlation["status"] == "not_supported":
                    continue
                if len(results) >= limit:
                    errors.append("CVE correlation limit reached; remaining software was not queried")
                    break
                correlation.update({
                    "asset": asset.get("host"),
                    "address": check.get("address"),
                    "port": check.get("port"),
                })
                results.append(correlation)
    report["vulnerabilities"] = results
    report.setdefault("summary", {})["cve_matches"] = sum(
        len(result.get("vulnerabilities", [])) for result in results
    )
    report["summary"]["server_component_cve_candidates"] = sum(
        finding.get("applicability") == "server_component_candidate"
        for result in results
        for finding in result.get("vulnerabilities", [])
    )
    report.setdefault("sources", []).append({
        "type": "osv_vulnerability_correlation",
        "status": "partial" if errors else "ok",
        "error": errors[0] if errors else None,
    })
    if errors:
        report.setdefault("warnings", []).extend(errors)
    report.setdefault("limitations", []).extend([
        "OSV package correlation is based on remote fingerprints and inferred package ecosystems.",
        "A package match is not a confirmed exploitable vulnerability; local package state and backports must be verified.",
    ])
    return report
