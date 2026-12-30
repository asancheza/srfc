import datetime


WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}


def _date(value):
    try:
        return datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
    except (TypeError, ValueError):
        return None


def classify_endpoint(check):
    http = check.get("http") or {}
    tls = http.get("tls") or {}
    service = check.get("service") or {}
    nmap = check.get("nmap") or {}
    observations = []
    technologies = []
    protocol = tls.get("version")
    if protocol:
        observations.append({
            "kind": "tls_version",
            "value": protocol,
            "risk": "high" if protocol in WEAK_TLS else "informational",
        })
    certificate = tls.get("certificate") or {}
    expiry = _date(certificate.get("notAfter"))
    if expiry:
        days = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        observations.append({
            "kind": "certificate_expiry",
            "value": certificate.get("notAfter"),
            "days_remaining": days,
            "risk": "high" if days < 0 else "medium" if days < 30 else "informational",
        })
        observations.append({
            "kind": "certificate_names",
            "value": certificate.get("subjectAltName") or [],
            "risk": "informational",
        })
    headers = {
        str(item.get("name", "")).lower(): str(item.get("value", ""))
        for item in http.get("headers", [])
    }
    server = headers.get("server", "")
    if server:
        technologies.append({"name": server.split("/", 1)[0], "version": server.split("/", 1)[1] if "/" in server else None,
                             "evidence": "Server header"})
    powered = headers.get("x-powered-by")
    if powered:
        technologies.append({
            "name": powered.split("/", 1)[0],
            "version": powered.split("/", 1)[1] if "/" in powered else None,
            "evidence": "X-Powered-By",
        })
    if "cloudflare" in server.lower() or any(key.startswith("cf-") for key in headers):
        observations.append({
            "kind": "cdn_boundary", "value": "Cloudflare",
            "risk": "informational",
            "confidence": "high",
        })
        technologies.append({"name": "Cloudflare", "version": None, "evidence": "response headers"})
    detected = nmap.get("service") or {}
    if detected.get("product"):
        technologies.append({
            "name": detected["product"],
            "version": detected.get("version"),
            "evidence": "Nmap service probe",
            "confidence": detected.get("conf"),
        })
    for item in service.get("software", []):
        technologies.append({
            "name": item.get("product"),
            "version": item.get("version"),
            "evidence": item.get("source"),
            "confidence": item.get("confidence"),
        })
    return {
        "technologies": technologies,
        "fingerprint_observations": observations,
        "tls": {
            "version": tls.get("version"),
            "cipher": tls.get("cipher"),
            "certificate_verified": tls.get("certificate_verified"),
        },
        "server_boundary": "cdn_edge" if any(
            item.get("kind") == "cdn_boundary" for item in observations
        ) else "direct_or_unknown",
    }


def enrich_fingerprints(report):
    technologies = {}
    for asset in report.get("assets", []):
        for check in asset.get("checks", []):
            if check.get("state") != "open":
                continue
            detail = classify_endpoint(check)
            check["fingerprint"] = detail
            for item in detail["technologies"]:
                key = (
                    str(item.get("name") or "").lower(),
                    str(item.get("version") or ""),
                )
                if key[0]:
                    technologies[key] = {
                        **item,
                        "assets": sorted(set(
                            technologies.get(key, {}).get("assets", []) + [asset.get("host")]
                        )),
                    }
    report["technology_inventory"] = list(technologies.values())
    report.setdefault("summary", {})["technologies"] = len(technologies)
    return report
