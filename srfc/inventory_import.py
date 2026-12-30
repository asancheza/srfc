import json
from pathlib import Path


def _component_from_cyclonedx(component):
    return {
        "name": component.get("name"),
        "version": component.get("version"),
        "type": component.get("type"),
        "purl": component.get("purl"),
        "licenses": [
            item.get("license", {}).get("id") or item.get("license", {}).get("name")
            for item in component.get("licenses", [])
            if isinstance(item, dict) and isinstance(item.get("license"), dict)
        ],
        "supplier": (component.get("supplier") or {}).get("name"),
        "bom_ref": component.get("bom-ref"),
    }


def import_sbom(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data.get("components"), list):
        components = [_component_from_cyclonedx(item) for item in data["components"] if isinstance(item, dict)]
        return {
            "format": "CycloneDX",
            "spec_version": data.get("specVersion"),
            "components": components,
        }
    if isinstance(data.get("packages"), list):
        components = []
        for package in data["packages"]:
            components.append({
                "name": package.get("name"),
                "version": package.get("versionInfo"),
                "type": "package",
                "purl": next(iter(package.get("externalRefs") or []), {}).get("referenceLocator"),
                "licenses": [package.get("licenseConcluded")],
                "supplier": package.get("supplier"),
                "bom_ref": package.get("SPDXID"),
            })
        return {
            "format": "SPDX",
            "spec_version": data.get("spdxVersion"),
            "components": components,
        }
    raise ValueError("Expected CycloneDX or SPDX JSON")


def import_cloud_inventory(path, provider="generic"):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = data if isinstance(data, list) else data.get("resources") or data.get("items") or []
    if not isinstance(rows, list):
        raise ValueError("Cloud/container inventory must contain a resource list")
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        normalized.append({
            "provider": row.get("provider") or provider,
            "account": row.get("account") or row.get("subscription") or row.get("project"),
            "region": row.get("region") or row.get("location"),
            "type": row.get("type") or row.get("kind") or row.get("resource_type"),
            "id": row.get("id") or row.get("arn") or row.get("resource_id") or row.get("name"),
            "name": row.get("name"),
            "public_endpoints": row.get("public_endpoints") or row.get("endpoints") or [],
            "image": row.get("image") or row.get("container_image"),
            "tags": row.get("tags") or {},
        })
    return normalized


def merge_inventory(report, cloud_paths=(), sbom_paths=()):
    cloud = []
    for path, provider in cloud_paths:
        cloud.extend(import_cloud_inventory(path, provider))
    sboms = [import_sbom(path) for path in sbom_paths]
    report["cloud_inventory"] = cloud
    report["sboms"] = sboms
    report.setdefault("summary", {})["cloud_resources"] = len(cloud)
    report["summary"]["sbom_components"] = sum(
        len(sbom.get("components", [])) for sbom in sboms
    )
    report.setdefault("sources", []).extend(
        {"type": "cloud_inventory_import", "status": "ok", "path": str(path), "provider": provider}
        for path, provider in cloud_paths
    )
    report["sources"].extend(
        {"type": "sbom_import", "status": "ok", "path": str(path)}
        for path in sbom_paths
    )
    report.setdefault("limitations", []).append(
        "Imported cloud/container/SBOM inventory is user-provided evidence and is not independently reconciled with the live providers."
    )
    return report
