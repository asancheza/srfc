import hashlib
import json
from pathlib import Path


def _severity(value):
    normalized = str(value or "").lower()
    if normalized in {"critical", "high", "medium", "low", "informational", "info"}:
        return "Informational" if normalized == "info" else normalized.title()
    return "Unknown"


def _common(source, title, severity, target, identifier, confidence="Unknown", description=""):
    digest = hashlib.sha256(
        "\0".join([source, identifier or "", target or "", title or ""]).encode()
    ).hexdigest()[:16]
    return {
        "id": digest,
        "source": source,
        "external_id": identifier or None,
        "title": title or "Imported security finding",
        "severity": _severity(severity),
        "confidence": confidence,
        "target": target or "",
        "description": description or "",
        "classification": "imported_scanner_finding",
        "owner": None,
        "tags": [],
    }


def import_zap(data):
    sites = data.get("site") or data.get("sites") or []
    findings = []
    for site in sites:
        alerts = site.get("alerts") or []
        for alert in alerts:
            instance = (alert.get("instances") or [{}])[0]
            findings.append(_common(
                "zap",
                alert.get("name") or alert.get("alert"),
                alert.get("riskdesc") or alert.get("risk"),
                instance.get("uri") or site.get("@name") or site.get("name"),
                str(alert.get("pluginid") or alert.get("pluginId") or alert.get("id") or ""),
                alert.get("confidence"),
                alert.get("desc") or alert.get("description"),
            ))
    return findings


def import_nuclei(data):
    findings = []
    rows = data if isinstance(data, list) else [data]
    for row in rows:
        info = row.get("info") or {}
        findings.append(_common(
            "nuclei",
            info.get("name") or row.get("template-id"),
            info.get("severity"),
            row.get("matched-at") or row.get("host"),
            row.get("template-id"),
            "High" if row.get("matcher-status") else "Medium",
            info.get("description"),
        ))
    return findings


def import_snyk(data):
    rows = data.get("vulnerabilities") or data.get("issues") or []
    findings = []
    for row in rows:
        package = row.get("packageName") or row.get("moduleName") or ""
        version = row.get("version") or ""
        findings.append(_common(
            "snyk",
            row.get("title") or row.get("id"),
            row.get("severity"),
            f"{package}@{version}".strip("@"),
            row.get("id"),
            "High" if row.get("isFixable") else "Medium",
            row.get("description"),
        ))
    return findings


def import_blackduck(data):
    rows = data.get("items") or data.get("findings") or data.get("vulnerabilities") or []
    findings = []
    for row in rows:
        component = row.get("componentName") or row.get("package") or row.get("name") or ""
        findings.append(_common(
            "blackduck",
            row.get("name") or row.get("title") or row.get("vulnerabilityName"),
            row.get("severity") or row.get("risk"),
            f"{component}@{row.get('componentVersionName') or row.get('version') or ''}".strip("@"),
            row.get("id") or row.get("vulnerabilityId") or row.get("cveId"),
            "Medium",
            row.get("description"),
        ))
    return findings


def load_findings(path, source):
    raw = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = [json.loads(line) for line in raw.splitlines() if line.strip()]
    loaders = {
        "zap": import_zap,
        "nuclei": import_nuclei,
        "snyk": import_snyk,
        "blackduck": import_blackduck,
    }
    if source not in loaders:
        raise ValueError("Unsupported finding source")
    deduplicated = {}
    for finding in loaders[source](data):
        identity = (finding["source"], finding["external_id"], finding["target"], finding["title"])
        deduplicated[identity] = finding
    return list(deduplicated.values())


def merge_imported_findings(report, paths):
    imported = []
    for source, path in paths:
        imported.extend(load_findings(path, source))
    report["imported_findings"] = imported
    report.setdefault("summary", {})["imported_findings"] = len(imported)
    report.setdefault("sources", []).extend({
        "type": f"{source}_findings_import",
        "status": "ok",
        "path": str(path),
    } for source, path in paths)
    report.setdefault("limitations", []).append(
        "Imported scanner findings are normalized from third-party output and are not independently validated."
    )
    return report
