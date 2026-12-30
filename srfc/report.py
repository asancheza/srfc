import base64
import csv
import hashlib
import html
import io
import json
import os
import copy
import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from importlib.resources import files
from pathlib import Path

from . import __version__
from .coverage import prioritize_findings, summarize_coverage
from .enrich import DNS_TYPES, build_ip_inventory


def escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _graph_label(value, limit=32):
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def resource_graph(report: dict, pdf: bool = False) -> str:
    assets = [asset for asset in report.get("assets", []) if asset.get("addresses")]
    if not assets:
        return ""
    nodes = []
    edges = []
    seed_nodes = list(dict.fromkeys(report.get("scope", {}).get("seeds", [])))
    host_nodes = [asset["host"] for asset in assets]
    ip_nodes = list(dict.fromkeys(
        address for asset in assets for address in asset.get("addresses", [])
    ))
    service_nodes = list(dict.fromkeys(
        (check.get("address"), check.get("port"), (check.get("service") or {}).get("protocol") or "tcp")
        for asset in assets
        for check in asset.get("checks", [])
        if check.get("state") == "open"
    ))
    evidence_nodes = []
    for query in report.get("dns_records", []):
        for record in query.get("records", [])[:4]:
            evidence_nodes.append((
                "dns", f"{query.get('host')}:{record.get('type')}", str(record.get("data", "")),
            ))
    for asset in assets:
        for check in asset.get("checks", []):
            certificate = ((check.get("http") or {}).get("tls") or {}).get("certificate") or {}
            if certificate:
                evidence_nodes.append((
                    "certificate", f"{asset['host']}:{check.get('port')}",
                    (certificate.get("notAfter") or "TLS certificate"),
                ))
                break
    for technology in (report.get("technology_inventory") or [])[:16]:
        evidence_nodes.append((
            "technology", technology.get("name") or "technology",
            technology.get("version") or technology.get("evidence") or "",
        ))
    for resource in (report.get("cloud_inventory") or [])[:20]:
        evidence_nodes.append((
            "cloud", f"{resource.get('provider')}:{resource.get('type')}:{resource.get('name')}",
            resource.get("region") or resource.get("account") or "",
        ))
    evidence_nodes = list(dict.fromkeys(evidence_nodes))[:28]
    finding_nodes = []
    for alert in (report.get("dast") or {}).get("alerts", [])[:14]:
        finding_nodes.append((
            "finding", alert.get("rule_id") or alert.get("id") or alert.get("name"),
            alert.get("name") or "Scanner alert",
        ))
    for package in (report.get("vulnerabilities") or [])[:6]:
        for vulnerability in package.get("vulnerabilities", [])[:4]:
            finding_nodes.append((
                "finding", vulnerability.get("id"), vulnerability.get("summary") or "",
            ))
    for finding in (report.get("imported_findings") or [])[:18]:
        finding_nodes.append((
            "finding", finding.get("external_id") or finding.get("id"), finding.get("title") or "",
        ))
    finding_nodes = list(dict.fromkeys(finding_nodes))[:18]
    host_nodes = host_nodes[:16]
    ip_nodes = ip_nodes[:12]
    service_nodes = service_nodes[:32]
    allowed = (
        {"seed:" + seed for seed in seed_nodes}
        | {"host:" + host for host in host_nodes}
        | {"ip:" + address for address in ip_nodes}
        | {
            f"service:{address}:{port}:{protocol}"
            for address, port, protocol in service_nodes
        }
        | {
            f"{kind}:{identifier}" for kind, identifier, _ in evidence_nodes
        }
        | {
            f"finding:{identifier}" for _, identifier, _ in finding_nodes
        }
    )
    for host in host_nodes:
        for seed in seed_nodes:
            if host == seed or host.endswith("." + seed):
                edges.append(("seed:" + seed, "host:" + host, "scope"))
                break
    for asset in assets:
        for address in asset.get("addresses", []):
            edges.append(("host:" + asset["host"], "ip:" + address, "resolves"))
        for check in asset.get("checks", []):
            if check.get("state") != "open":
                continue
            key = (
                check.get("address"), check.get("port"),
                (check.get("service") or {}).get("protocol") or "tcp",
            )
            service_id = f"service:{key[0]}:{key[1]}:{key[2]}"
            edges.append(("ip:" + check.get("address", ""), service_id, "open"))
        for query in report.get("dns_records", []):
            if query.get("host") == asset["host"] or query.get("host", "").endswith("." + asset["host"]):
                for record in query.get("records", [])[:4]:
                    key = f"dns:{query.get('host')}:{record.get('type')}"
                    edges.append(("host:" + asset["host"], key, "evidence"))
        for check in asset.get("checks", []):
            certificate = ((check.get("http") or {}).get("tls") or {}).get("certificate") or {}
            if certificate:
                edges.append((
                    "host:" + asset["host"],
                    f"certificate:{asset['host']}:{check.get('port')}",
                    "evidence",
                ))
    for technology in (report.get("technology_inventory") or []):
        for asset in technology.get("assets", []):
            if f"host:{asset}" in allowed:
                edges.append(("host:" + asset, "technology:" + str(technology.get("name") or "technology"), "observed"))
    for resource in (report.get("cloud_inventory") or []):
        for endpoint in resource.get("public_endpoints", []):
            for host in host_nodes:
                if host in str(endpoint):
                    edges.append((
                        "host:" + host,
                        f"cloud:{resource.get('provider')}:{resource.get('type')}:{resource.get('name')}",
                        "evidence",
                    ))
    for finding in (report.get("dast") or {}).get("alerts", [])[:14]:
        url = (finding.get("request") or {}).get("url", "")
        for host in host_nodes:
            if host in url:
                edges.append(("host:" + host, "finding:" + str(finding.get("rule_id") or finding.get("id") or finding.get("name")), "finding"))
                break
    for package in (report.get("vulnerabilities") or []):
        host = package.get("asset")
        for vulnerability in package.get("vulnerabilities", [])[:4]:
            edges.append((
                "host:" + str(host), "finding:" + str(vulnerability.get("id")), "finding",
            ))
    for imported in (report.get("imported_findings") or [])[:18]:
        target = str(imported.get("target") or "")
        for host in host_nodes:
            if host in target:
                edges.append((
                    "host:" + host,
                    "finding:" + str(imported.get("external_id") or imported.get("id")),
                    "finding",
                ))
                break

    edges = [
        edge for edge in edges
        if edge[0] in allowed and edge[1] in allowed
    ]
    width = 1380
    max_rows = max(
        len(seed_nodes), len(host_nodes), len(ip_nodes), len(service_nodes),
        len(evidence_nodes), len(finding_nodes), 1,
    )
    height = max(310, 62 + max_rows * 46)
    positions = {}
    columns = [
        ("seed", seed_nodes, 24, 170),
        ("host", host_nodes, 250, 190),
        ("ip", ip_nodes, 510, 170),
        ("service", service_nodes, 730, 230),
        ("evidence", evidence_nodes, 980, 190),
        ("finding", finding_nodes, 1190, 170),
    ]
    for kind, values, x, node_width in columns:
        count = len(values)
        gap = min(46, (height - 80) / max(count, 1))
        start = 44 + (height - 90 - (count - 1) * gap) / 2
        for index, value in enumerate(values):
            if kind == "service":
                address, port, protocol = value
                node_id = f"service:{address}:{port}:{protocol}"
                label = f"{protocol.upper()} {port}"
                detail = address
            elif kind == "evidence":
                evidence_kind, identifier, detail = value
                node_id = f"{evidence_kind}:{identifier}"
                label = f"{evidence_kind.upper()}: {identifier}"
            elif kind == "finding":
                _, identifier, detail = value
                node_id = f"finding:{identifier}"
                label = identifier
            else:
                node_id = f"{kind}:{value}"
                label = value
                detail = {
                    "seed": "AUTHORIZED SCOPE",
                    "host": "RESOLVED HOST",
                    "ip": "PUBLIC ADDRESS",
                }.get(kind, "")
            positions[node_id] = (x, start + index * gap, node_width, label, detail, kind)
            nodes.append((node_id, x, start + index * gap, node_width, label, detail, kind))
    edge_markup = []
    for source, destination, label in edges:
        if source not in positions or destination not in positions:
            continue
        sx, sy, sw, *_ = positions[source]
        dx, dy, _, *_ = positions[destination]
        sy += 18
        dy += 18
        edge_markup.append(
            f'<path class="graph-edge {escape(label)}" d="M {sx + sw} {sy} '
            f'C {(sx + sw + dx) / 2:.1f} {sy}, {(sx + sw + dx) / 2:.1f} {dy}, {dx} {dy}"/>'
        )
    node_markup = []
    for node_id, x, y, node_width, label, detail, kind in nodes:
        node_markup.append(
            f'<g class="graph-node {escape(kind)}">'
            f'<rect x="{x}" y="{y}" width="{node_width}" height="36" rx="6"/>'
            f'<text x="{x + 10}" y="{y + 14}" class="graph-title">{escape(_graph_label(label))}</text>'
            f'<text x="{x + 10}" y="{y + 28}" class="graph-detail">{escape(_graph_label(detail, 28))}</text>'
            '</g>'
        )
    title = "Resource graph · resolved assets only" if not pdf else "Resource graph"
    return (
        f'<div class="resource-graph{" pdf" if pdf else ""}">'
        f'<div class="graph-header"><h3>{escape(title)}</h3>'
        f'<span>{len(host_nodes)} hosts · {len(ip_nodes)} IPs · {len(service_nodes)} services · '
        f'{len(evidence_nodes)} evidence · {len(finding_nodes)} findings</span></div>'
        f'<div class="graph-viewport"><svg viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Graph of domains, hosts, public addresses, and open services">'
        '<defs><marker id="graph-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">'
        '<polygon points="0 0, 7 3.5, 0 7"/></marker></defs>'
        + "".join(edge_markup)
        + "".join(node_markup)
        + '</svg></div><div class="graph-legend">'
        '<span><i class="seed"></i>Scope</span><span><i class="host"></i>Resolved host</span>'
        '<span><i class="ip"></i>Public IP</span><span><i class="service"></i>Open service</span>'
        '<span><i class="evidence"></i>Evidence</span><span><i class="finding"></i>Finding</span>'
        '</div></div>'
    )


def render_ip_csv(report: dict) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["ip", "family", "hosts", "asn", "network_holder", "announced_prefix",
                     "registered_network", "ptr", "enrichment_status"])
    for entry in report.get("ip_inventory", build_ip_inventory(report)):
        routing = entry.get("routing") or {}
        registration = entry.get("registration") or {}
        row = [
            entry["address"], str(entry["family"]), "; ".join(entry["hosts"]),
            "; ".join(str(item["asn"]) for item in routing.get("asns", [])),
            "; ".join(item["holder"] for item in routing.get("asns", [])),
            routing.get("prefix") or "", registration.get("name") or "",
            "; ".join(entry.get("reverse_dns", [])), entry["enrichment_status"],
        ]
        writer.writerow([
            "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else value
            for value in row
        ])
    return output.getvalue()


def _public_host(value):
    host = str(value or "").strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def report_brand(report):
    for site in (report.get("web") or {}).get("sites", []):
        brand = site.get("brand") or {}
        content_type = brand.get("content_type")
        data = brand.get("data")
        if (
            content_type in {"image/png", "image/jpeg", "image/webp", "image/gif",
                             "image/x-icon", "image/vnd.microsoft.icon"}
            and isinstance(data, str)
            and 0 < len(data) <= 174768
            and re.fullmatch(r"[A-Za-z0-9+/=]+", data)
        ):
            return {
                "url": brand.get("url"),
                "data_uri": f"data:{content_type};base64,{data}",
            }
    return None


def report_brand_name(report):
    seeds = report.get("scope", {}).get("seeds") or []
    if not seeds:
        return ""
    host = _public_host(seeds[0])
    return host.split(".", 1)[0].replace("-", " ").title()


def merge_reports(base: dict, additions: dict) -> dict:
    merged = copy.deepcopy(base)
    base_hosts = {_public_host(host) for host in merged.get("scope", {}).get("seeds", [])}
    addition_hosts = {_public_host(host) for host in additions.get("scope", {}).get("seeds", [])}
    if base_hosts and addition_hosts and not base_hosts.intersection(addition_hosts):
        raise ValueError("Reports target different authorized sites")
    for key in ("dast", "web", "verification"):
        if additions.get(key):
            merged[key] = copy.deepcopy(additions[key])
    if additions.get("scope", {}).get("external_dast"):
        merged["scope"]["external_dast"] = True
        for key in ("dast_target", "requested_dast_target", "redirect_chain"):
            if key in additions["scope"]:
                merged["scope"][key] = copy.deepcopy(additions["scope"][key])
    for key in ("sources", "warnings", "limitations"):
        existing = merged.get(key) or []
        seen = set(json.dumps(item, sort_keys=True, ensure_ascii=False) for item in existing)
        merged[key] = list(existing)
        for item in additions.get(key, []) or []:
            identity = json.dumps(item, sort_keys=True, ensure_ascii=False)
            if identity not in seen:
                seen.add(identity)
                merged[key].append(copy.deepcopy(item))
    merged["finished_at"] = max(
        merged.get("finished_at", ""),
        additions.get("finished_at", ""),
    )
    return merged


def merge_brand(report: dict, branding_report: dict) -> dict:
    validated = report_brand(branding_report)
    if not validated:
        raise ValueError("Branding report does not contain a valid raster logo or icon")
    brand = copy.deepcopy(next(
        site["brand"]
        for site in (branding_report.get("web") or {}).get("sites", [])
        if site.get("brand")
    ))
    merged = copy.deepcopy(report)
    sites = ((merged.get("web") or {}).get("sites") or [])
    if sites:
        sites[0]["brand"] = brand
    else:
        merged["web"] = {
            "sites": [{
                "seed": safe_brand_seed(merged),
                "pages": [], "logins": [], "external_auth": [],
                "external_links": [], "http_errors": [], "referenced_urls": [],
                "endpoints": [], "forms": [], "brand": brand,
                "errors": [], "requests": 0, "limited": True,
            }],
            "requests": 0, "javascript": False,
        }
    merged.setdefault("sources", []).append({
        "type": "published_site_brand",
        "status": "ok",
        "url": brand.get("url"),
    })
    return merged


def safe_brand_seed(report):
    seeds = report.get("scope", {}).get("seeds") or ["unknown"]
    return f"https://{seeds[0]}/"


def export_pdf(html_path: Path, output_path: Path) -> None:
    candidates = [
        os.environ.get("CHROME_BIN"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
    ]
    executable = next((Path(item) for item in candidates if item and Path(item).is_file()), None)
    if not executable:
        raise RuntimeError("Chrome or Chromium is required for PDF export")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="srfc-pdf-") as profile:
        try:
            subprocess.run(
                [
                    str(executable), "--headless", "--disable-gpu",
                    f"--user-data-dir={profile}",
                    f"--print-to-pdf={output_path.resolve()}",
                    "--no-pdf-header-footer",
                    html_path.resolve().as_uri(),
                ],
                check=True, capture_output=True, text=True, timeout=120,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("PDF export exceeded 120 seconds") from exc
        except subprocess.SubprocessError as exc:
            raise RuntimeError("Chrome failed to export the report PDF") from exc
    if not output_path.is_file() or output_path.stat().st_size == 0:
        raise RuntimeError("PDF export did not produce an output file")


def _pdf_list(items):
    return "".join(f"<li>{escape(item)}</li>" for item in items)


def _pdf_table(headers, rows, empty_label=""):
    if not rows and not empty_label:
        return ""
    return (
        '<table><thead><tr>'
        + "".join(f"<th>{escape(header)}</th>" for header in headers)
        + "</tr></thead><tbody>"
        + (
            "".join(
                "<tr>" + "".join(f"<td>{value}</td>" for value in row) + "</tr>"
                for row in rows
            )
            or f'<tr><td colspan="{len(headers)}" class="empty">{escape(empty_label)}</td></tr>'
        )
        + "</tbody></table>"
    )


def _group_pdf_alerts(report):
    grouped = {}
    active_rules = set((report.get("dast") or {}).get("engine", {}).get("rules", {}))
    for item in (report.get("dast") or {}).get("alerts", []):
        active = item.get("rule_id") in active_rules
        identity = (
            item.get("rule_id"),
            item.get("parameter", ""),
            item.get("request", {}).get("method") if active else "",
            item.get("request", {}).get("url") if active else "",
        )
        if identity not in grouped:
            grouped[identity] = {
                **item,
                "occurrences": item.get("occurrences", 1),
                "affected_urls": list(item.get("affected_urls") or [item.get("request", {}).get("url", "")])[:12],
            }
        else:
            grouped[identity]["occurrences"] += item.get("occurrences", 1)
            for url in item.get("affected_urls") or [item.get("request", {}).get("url", "")]:
                if len(grouped[identity]["affected_urls"]) < 12 and url not in grouped[identity]["affected_urls"]:
                    grouped[identity]["affected_urls"].append(url)
    return sorted(
        grouped.values(),
        key=lambda item: ({"High": 0, "Medium": 1, "Low": 2, "Informational": 3}.get(item.get("risk"), 4),
                          item.get("name", "")),
    )


def render_pdf_html(report: dict) -> str:
    scope = report.get("scope", {})
    target = ", ".join(scope.get("seeds") or ["unknown"])
    brand = report_brand(report)
    brand_name = report_brand_name(report) if brand else ""
    generated = report.get("finished_at", "")
    summary = report.get("summary", {})
    prioritize_findings(report)
    coverage = report.get("coverage") or summarize_coverage(report)
    report["coverage"] = coverage
    inventory = report.get("ip_inventory", build_ip_inventory(report))
    dns_types = {number: name for name, number in DNS_TYPES.items()}
    styles = """
    @page { size: A4; margin: 0; background: #080d17; }
    @page :left { background: #080d17; }
    @page :right { background: #080d17; }
    * { box-sizing: border-box; }
    html, body { margin: 0; background: #080d17; color: #e8edf7; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 9.2pt; line-height: 1.45; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    body { counter-reset: pages; min-height: 100%; padding: 0; background-color: #080d17; }
    h1, h2, h3, p { margin-top: 0; }
    h1 { margin: 4mm 0 2mm; font-size: 28pt; line-height: 1.05; letter-spacing: -1px; }
    h2 { margin: 0 0 4mm; font-size: 15pt; color: #f8faff; letter-spacing: -.25px; }
    h3 { margin: 0 0 2mm; font-size: 10.5pt; color: #cbd4e8; }
    .kicker, .eyebrow { color: #8f9cff; font-size: 7.5pt; letter-spacing: 1.5px; text-transform: uppercase; font-weight: 700; }
    .muted { color: #8f9bb0; }
    .cover { height: 297mm; padding: 24mm 20mm 18mm; position: relative; border: 0; background: linear-gradient(145deg, #0b1424, #11142a 68%, #151124); break-after: page; }
    .brand { display: inline-flex; align-items: center; gap: 3mm; color: #fff; font-weight: 700; font-size: 15pt; }
    .brand-logo { max-width: 52mm; max-height: 11mm; object-fit: contain; object-position: left center; }
    .brand-mark { width: 10mm; height: 10mm; display: inline-grid; place-items: center; border-radius: 2.5mm; background: #665de2; color: #fff; font: italic 20pt Georgia, serif; }
    .cover-main { margin-top: 42mm; }
    .cover-target { font: 14pt ui-monospace, SFMono-Regular, Menlo, monospace; color: #b8c1ff; word-break: break-word; }
    .cover-note { width: 75%; margin-top: 6mm; color: #9ca8bd; font-size: 11pt; }
    .cover-meta { position: absolute; left: 20mm; right: 20mm; bottom: 18mm; display: grid; grid-template-columns: repeat(3, 1fr); gap: 4mm; border-top: 1px solid #323d59; padding-top: 5mm; }
    .cover-meta b { display: block; color: #dce3f4; font-size: 8pt; }
    .cover-meta span { color: #8e9ab0; font-size: 8pt; }
    .section { margin: 0; padding: 18mm 14mm 14mm; background: #080d17; break-inside: auto; }
    .page-section { break-before: page; }
    .section-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8mm; border-bottom: 1px solid #2b354e; padding-bottom: 2.5mm; margin-bottom: 4mm; }
    .section-head h2 { margin: 0; }
    .badge { color: #bbc1ff; border: 1px solid #444c7c; background: #171b35; padding: 1.3mm 2.4mm; border-radius: 2mm; font-size: 7pt; white-space: nowrap; }
    .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3mm; margin: 0 0 5mm; }
    .card { padding: 4mm; min-height: 20mm; background: #111a2a; border: 1px solid #29344b; border-radius: 2.5mm; }
    .card b { display: block; color: #fff; font-size: 18pt; line-height: 1.1; }
    .card span { display: block; color: #929db1; font-size: 7.5pt; margin-top: 1mm; }
    .note { color: #b5bfd2; background: #101827; border-left: 2mm solid #7c72e8; padding: 3mm 4mm; margin: 3mm 0 5mm; border-radius: 0 2mm 2mm 0; }
    table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 7.7pt; table-layout: fixed; margin: 3mm 0 5mm; border: 1px solid #2a344b; border-radius: 2mm; overflow: hidden; }
    thead { display: table-header-group; }
    tr { break-inside: avoid; page-break-inside: avoid; }
    th { padding: 2.5mm 2.7mm; color: #aab6cc; background: #182238; text-align: left; text-transform: uppercase; letter-spacing: .4px; font-size: 6.8pt; font-weight: 650; border-bottom: 1px solid #34405d; }
    td { padding: 2.7mm; color: #d5dcea; background: #0e1625; vertical-align: top; overflow-wrap: anywhere; word-break: break-word; border-top: 1px solid #222c40; }
    tr:nth-child(even) td { background: #111a2b; }
    .empty { color: #778399; font-style: italic; text-align: center; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 7.1pt; }
    .status { display: inline-block; padding: .8mm 1.6mm; border-radius: 2mm; background: #1b2b28; color: #9de2bc; font-weight: 650; font-size: 6.8pt; }
    .risk-high { color: #ffb4ad; }
    .risk-medium { color: #f3d08c; }
    .risk-low { color: #aab9d7; }
    .finding { margin: 0 0 5mm; padding: 4mm; background: #101827; border: 1px solid #2a344d; border-left: 2mm solid #7b72df; border-radius: 2.5mm; break-inside: avoid; }
    .finding-head { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: start; gap: 3mm; }
    .finding h3 { margin-bottom: 1mm; color: #f1f4fb; font-size: 11pt; }
    .finding p { margin: 2mm 0; }
    .finding .fix { margin-top: 3mm; padding: 3mm; background: #0b1321; border-radius: 2mm; color: #cdd7e9; }
    .finding .fix b { color: #bdb7ff; }
    .urls { margin-top: 2mm; color: #8996ad; font: 6.7pt/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; }
    ul { margin: 2mm 0 4mm 5mm; padding-left: 4mm; color: #c9d1df; }
    li { margin-bottom: 1.5mm; }
    .footer { margin-top: 7mm; border-top: 1px solid #29344a; padding-top: 3mm; color: #758198; font-size: 7pt; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; }
    .panel { padding: 4mm; background: #101827; border: 1px solid #29344b; border-radius: 2.5mm; }
    .resource-graph { margin: 0 0 6mm; padding: 3mm; background: #0b1321; border: 1px solid #29344b; border-radius: 2.5mm; break-inside: avoid; }
    .resource-graph .graph-header { display: flex; justify-content: space-between; align-items: baseline; gap: 4mm; margin-bottom: 2mm; }
    .resource-graph .graph-header h3 { margin: 0; font-size: 10pt; }
    .resource-graph .graph-header span { color: #8996ad; font-size: 7pt; }
    .resource-graph .graph-viewport { overflow: hidden; }
    .resource-graph svg { display: block; width: 100%; height: auto; }
    .resource-graph .graph-edge { fill: none; stroke: #44475a; stroke-width: 1.2; marker-end: url(#graph-arrow); }
    .resource-graph .graph-node rect { fill: #171922; stroke: #333642; }
    .resource-graph .graph-node.seed rect { fill: #252238; stroke: #514c7d; }
    .resource-graph .graph-node.host rect { fill: #171f31; stroke: #345078; }
    .resource-graph .graph-node.ip rect { fill: #18271f; stroke: #37684e; }
    .resource-graph .graph-node.service rect { fill: #232017; stroke: #65583a; }
    .resource-graph .graph-node.evidence rect { fill: #241a2b; stroke: #654978; }
    .resource-graph .graph-node.finding rect { fill: #2a1b1b; stroke: #754a4a; }
    .resource-graph .graph-title { fill: #e5e7ee; font: 8.2px ui-monospace, monospace; }
    .resource-graph .graph-detail { fill: #8791a6; font: 6.3px ui-monospace, monospace; }
    .resource-graph .graph-legend { display: none; }
    """

    summary_values = [
        ("Assets", summary.get("hosts_inspected", len(report.get("assets", []))), "resolved hosts"),
        ("Public IPs", summary.get("unique_public_ips", len(inventory)), "deduplicated"),
        ("Open endpoints", summary.get("open_tcp_endpoints", 0), f'{summary.get("tcp_endpoints_checked", 0)} checked'),
        ("DNS records", summary.get("dns_record_count", sum(len(q.get("records", [])) for q in report.get("dns_records", []))), "public DNS"),
    ]
    cards = "".join(
        f'<div class="card"><b>{escape(value)}</b><span>{escape(label)}<br>{escape(note)}</span></div>'
        for label, value, note in summary_values
    )
    ip_rows = []
    for item in inventory:
        routing = item.get("routing") or {}
        registration = item.get("registration") or {}
        ip_rows.append([
            f'<span class="mono">{escape(item.get("address", ""))}</span>',
            escape(", ".join(item.get("hosts", []))),
            escape(", ".join(f'{asn.get("holder", "")} ({asn.get("asn", "")})' for asn in routing.get("asns", []))),
            escape(registration.get("name") or routing.get("prefix") or ""),
            escape(", ".join(item.get("reverse_dns", [])) or "None"),
            escape(item.get("enrichment_status", "unknown")),
        ])
    dns_rows = [
        [
            f'<span class="mono">{escape(query.get("host", ""))}</span>',
            escape(dns_types.get(record.get("type"), record.get("type", ""))),
            f'<span class="mono">{escape(record.get("data", ""))}</span>',
            escape(record.get("ttl", "")),
        ]
        for query in report.get("dns_records", [])
        for record in query.get("records", [])
    ]
    asset_rows = []
    port_rows = []
    version_rows = []
    for asset in report.get("assets", []):
        if not asset.get("addresses"):
            continue
        if not asset.get("addresses"):
            continue
        checks = asset.get("checks", [])
        open_checks = sorted(
            f'{item.get("port")}/{item.get("service", {}).get("protocol") or "tcp"}'
            for item in checks if item.get("state") == "open"
        )
        asset_rows.append([
            f'<span class="mono">{escape(asset.get("host", ""))}</span>',
            escape(", ".join(asset.get("addresses", []))),
            escape(", ".join(open_checks) or "None"),
            escape(", ".join(asset.get("sources", []))),
        ])
        for check in checks:
            if check.get("state") != "open":
                continue
            if check.get("port") == 8000 and check.get("http"):
                http_headers = {
                    header["name"].lower(): header["value"]
                    for header in (check["http"].get("headers") or [])
                }
                check = {
                    **check,
                    "service_note": (
                        "HTTP Basic authentication; "
                        + http_headers.get("www-authenticate", "realm not disclosed")
                    ),
                }
            service = check.get("service") or {}
            software = service.get("software") or []
            products = []
            for item in software:
                product = item.get("product") or "unknown"
                version = item.get("version")
                products.append(product + (f" {version}" if version else ""))
            nmap = check.get("nmap") or {}
            detected_service = nmap.get("service") if isinstance(nmap.get("service"), dict) else {}
            detected_products = []
            if detected_service.get("product"):
                detected_products.append(
                    detected_service["product"]
                    + (f" {detected_service['version']}" if detected_service.get("version") else "")
                )
            products.extend(
                item for item in detected_products if item not in products
            )
            port_rows.append([
                f'<span class="mono">{escape(check.get("address", ""))}</span>',
                escape(check.get("port", "")),
                escape(service.get("protocol") or "tcp"),
                escape(
                    ", ".join(products)
                    or detected_service.get("name")
                    or "No fingerprint"
                ),
                escape(detected_service.get("method") or service.get("probe_method") or "native"),
                escape(
                    (detected_service.get("conf") or "unverified")
                    + (f" — {check['service_note']}" if check.get("service_note") else "")
                ),
            ])
            for analysis in check.get("vulnerability_analysis", []):
                cves = ", ".join(
                    f"{item['id']} ({item['status']})" for item in analysis.get("checked", [])
                )
                version_rows.append([
                    f'<span class="mono">{escape(check.get("address", ""))}:{escape(check.get("port", ""))}</span>',
                    escape(analysis.get("product", "")),
                    escape(analysis.get("observed_version") or "Unknown / hidden"),
                    escape(analysis.get("classification", "")),
                    escape(cves or "No reliable CVE mapping"),
                    escape(analysis.get("limitation", "")),
                ])
    source_rows = [
        [
            escape(source.get("type", "source")),
            escape(source.get("domain") or source.get("host") or source.get("name") or ""),
            escape(source.get("status", "")),
            f'<span class="mono">{escape(source.get("url") or source.get("source") or "")}</span>',
        ]
        for source in report.get("sources", [])
    ]
    cve_rows = []
    for package in report.get("vulnerabilities", []):
        for finding in package.get("vulnerabilities", []):
            cve_rows.append([
                escape(
                    f'{package.get("asset", "")}:{package.get("port", "")} '
                    f'{package.get("product", "")} {package.get("package_version", "")}'
                ),
                escape(", ".join(finding.get("cves") or []) or finding.get("id", "")),
                escape(finding.get("severity", "Unknown")),
                escape(finding.get("classification", "package_version_match")),
                escape(finding.get("applicability", "requires_review")),
                escape(finding.get("summary", "")),
            ])
    cloud_rows = [
        [
            escape(item.get("provider", "")),
            escape(item.get("account", "")),
            escape(item.get("region", "")),
            escape(item.get("type", "")),
            escape(item.get("name") or item.get("id") or ""),
            escape(", ".join(item.get("public_endpoints", []))),
            escape(item.get("image", "")),
        ]
        for item in report.get("cloud_inventory", [])
    ]
    sbom_rows = [
        [
            escape(sbom.get("format", "")),
            escape(component.get("name", "")),
            escape(component.get("version", "")),
            escape(component.get("type", "")),
            f'<span class="mono">{escape(component.get("purl", ""))}</span>',
            escape(", ".join(component.get("licenses") or [])),
        ]
        for sbom in report.get("sboms", [])
        for component in sbom.get("components", [])
    ][:500]
    imported_rows = [
        [
            escape(item.get("source", "")),
            escape(item.get("external_id", "")),
            escape(item.get("title", "")),
            escape(item.get("severity", "")),
            escape(item.get("target", "")),
            escape(item.get("owner") or "Unassigned"),
        ]
        for item in report.get("imported_findings", [])
    ]
    web = report.get("web") or {}
    sites = web.get("sites") or []
    web_rows = []
    for site in sites:
        for page in site.get("pages", [])[:100]:
            web_rows.append([
                f'<span class="mono">{escape(page.get("url", ""))}</span>',
                escape(page.get("status", "")),
                escape(page.get("content_type", "")),
                escape(page.get("bytes", "")),
            ])
    form_rows = []
    web_endpoint_rows = []
    error_rows = []
    for site in sites:
        for form in site.get("forms", site.get("logins", [])):
            form_rows.append([
                f'<span class="mono">{escape(form.get("url", ""))}</span>',
                escape(form.get("method", "")),
                f'<span class="mono">{escape(form.get("action", ""))}</span>',
                escape(", ".join(form.get("input_types", []))),
            ])
        for endpoint in site.get("endpoints", []):
            web_endpoint_rows.append([
                escape(endpoint.get("method", "")),
                f'<span class="mono">{escape(endpoint.get("url", ""))}</span>',
                escape(endpoint.get("kind", "")),
            ])
        for item in site.get("http_errors", []):
            error_rows.append([
                f'<span class="mono">{escape(item.get("url", ""))}</span>',
                escape(item.get("status", "")),
                escape(item.get("content_type", "")),
            ])
    alerts = _group_pdf_alerts(report)
    finding_html = []
    for item in alerts:
        urls = "".join(f"<div>{escape(url)}</div>" for url in (item.get("affected_urls") or []))
        risk_class = f"risk-{str(item.get('risk', '')).lower()}"
        autoremediation = item.get("autoremediation") or {}
        finding_html.append(
            f'<article class="finding"><div class="finding-head">'
            f'<div><h3>{escape(item.get("name", "Scanner alert"))}</h3>'
            f'<div class="muted mono">{escape(item.get("rule_id", ""))} · {escape(item.get("category", ""))}</div></div>'
            f'<span class="{risk_class}">{escape(item.get("risk", "Unknown"))}</span>'
            f'<span class="badge">{escape(item.get("priority_score", "not scored"))}/100 priority · '
            f'{escape(item.get("occurrences", 1))} occurrence(s)</span></div>'
            f'<p class="muted">Confidence: {escape(item.get("confidence", "Unknown"))}. '
            f'Status: {escape(item.get("finding_status", "unverified"))}. '
            f'Classification: unverified scanner alert.</p>'
            f'<div class="fix"><b>Recommended remediation</b><br>'
            f'{escape(item.get("remediation") or "Reproduce manually and apply the minimum safe fix.")}</div>'
            f'<p class="muted">Autoremediation: {escape("Enabled" if autoremediation.get("enabled") else "Not applied")}. '
            f'{escape(autoremediation.get("reason") or "Manual review required.")}</p>'
            f'<div class="urls">{urls}</div></article>'
        )
    verification = report.get("verification") or {}
    verification_rows = []
    for item in verification.get("observations", []):
        classification = item.get("classification", {})
        reproduced = []
        if classification.get("csp_missing"):
            reproduced.append("CSP missing and no meta policy")
        if classification.get("report_only_without_enforcement"):
            reproduced.append("CSP report-only without enforcement")
        reproduced.extend(
            f'Cookie {cookie.get("name")} lacks Secure'
            for cookie in classification.get("cookies_without_secure", [])
        )
        verification_rows.append([
            f'<span class="mono">{escape(item.get("url", ""))}</span>',
            escape(item.get("samples", [{}])[0].get("status", "")),
            escape("Stable" if classification.get("stable") else "Differed"),
            escape(", ".join(reproduced) or "No reproduced configuration issue"),
        ])
    auth_surface_pdf_rows = []
    for item in verification.get("auth_surface_observations", []):
        auth_surface_pdf_rows.append([
            escape(item.get("kind", "")),
            f'<span class="mono">{escape(item.get("url", ""))}</span>',
            escape(
                "Potential cross-account 2xx"
                if item.get("kind") == "bola_object" and item.get("potential_cross_account_access")
                else "Differed" if item.get("difference") else "No material difference"
            ),
            escape(
                f'{item.get("owner_status", "")}/{item.get("other_account_status", "")}'
                if item.get("kind") == "bola_object"
                else f'{item.get("anonymous_status", "")}/{item.get("authenticated_status", "")}'
            ),
        ])
    limitations = report.get("limitations") or []
    warnings = [
        warning for warning in (report.get("warnings") or [])
        if not warning.startswith("DNS failed for ")
    ]
    unresolved_count = sum(
        1 for warning in (report.get("warnings") or [])
        if warning.startswith("DNS failed for ")
    )
    if unresolved_count:
        warnings.append(
            f"{unresolved_count} wordlist DNS candidates did not resolve and were omitted from the asset tables."
        )
    sources_note = (
        f"{len(report.get('sources', []))} discovery sources recorded. "
        f"Report is a point-in-time observation and not proof of absence."
    )
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        f"<title>srfc report / {escape(target)}</title><style>{styles}</style></head><body>"
        f'<section class="cover"><div class="brand">'
        + (
            f'<img class="brand-logo" src="{escape(brand["data_uri"])}" alt="">'
            if brand else
            '<span class="brand-mark">s</span>'
        )
        + ' <span>SECURITY REPORT</span></div>'
        f'<div class="cover-main"><div class="kicker">External attack surface assessment</div>'
        f'<h1>{escape(brand_name or target)}</h1><div class="cover-target">{escape(scope.get("dast_target") or target)}</div>'
        f'<p class="cover-note">Combined asset inventory, routing and DNS evidence, public web discovery, '
        f'and bounded OWASP ZAP observations. Scanner findings remain unverified until independently reproduced.</p></div>'
        f'<div class="cover-meta"><div><b>Generated</b><span>{escape(generated)}</span></div>'
        f'<div><b>Mode</b><span>{escape("Authorized DAST" if scope.get("external_dast") else "Surface assessment")}</span></div>'
        f'<div><b>Evidence</b><span>{escape(sources_note)}</span></div></div></section>'
        f'<section class="section page-section"><div class="section-head"><h2>Executive summary</h2>'
        f'<span class="badge">POINT-IN-TIME</span></div><div class="cards">{cards}</div>'
        f'<div class="note"><b>Assessment boundary.</b> The report records observed and unverified evidence. '
        f'No scanner alert is a confirmed vulnerability unless an independent reproduction is performed.</div>'
        f'<div class="two-col"><div class="panel"><h3>Coverage</h3><ul>'
        f'<li>Network: {coverage["network"]["services_identified"]}/{coverage["network"]["endpoints_open"]} open services identified; '
        f'{coverage["network"]["versions_observed"]} versioned.</li>'
        f'<li>Web: {coverage["web"]["pages_observed"]} pages, {coverage["web"]["forms_observed"]} forms, '
        f'{coverage["web"]["javascript_endpoints"]} JS endpoints.</li>'
        f'<li>DAST: {coverage["dast"]["status"]}, {coverage["dast"]["active_rules"]} active rules, '
        f'{coverage["dast"]["active_alerts"]} active and {coverage["dast"]["passive_alerts"]} passive grouped alerts.</li>'
        f'<li>Verification: {coverage["verification"]["status"]}, {coverage["verification"]["paths"]} paths, '
        f'{coverage["verification"]["reproduced_issues"]} reproduced issue classes.</li></ul></div>'
        f'<div class="panel"><h3>Warnings & limitations</h3><ul>{_pdf_list(warnings + limitations) or "<li>None recorded.</li>"}</ul></div></div></section>'
        f'<section class="section page-section"><div class="section-head"><h2>Assets and IP inventory</h2>'
        f'<span class="badge">{len(asset_rows)} assets · {len(ip_rows)} addresses</span></div>'
        + resource_graph(report, pdf=True)
        + _pdf_table(["Host", "Addresses", "Open services", "Sources"], asset_rows)
        + _pdf_table(
            ["IP", "Port", "Service", "Product / version", "Probe", "Confidence"],
            port_rows,
        )
        + _pdf_table(
            ["Endpoint", "Product", "Observed version", "Fingerprint class", "CVE assessment", "Limitation"],
            version_rows,
        )
        + _pdf_table(["IP", "Hosts", "Routing / ASN", "Registration", "PTR", "Status"], ip_rows)
        + '</section>'
        f'<section class="section page-section"><div class="section-head"><h2>DNS and discovery sources</h2>'
        f'<span class="badge">{len(dns_rows)} DNS rows</span></div>'
        + _pdf_table(["Host", "Type", "Value", "TTL"], dns_rows)
        + _pdf_table(["Type", "Target", "Status", "Source"], source_rows)
        + (
            _pdf_table(
                ["Package", "CVE", "Severity", "Classification", "Applicability", "Summary"],
                cve_rows,
            )
            if cve_rows else ""
        )
        + '</section>'
        + (
            '<section class="section page-section"><div class="section-head"><h2>Cloud, containers and SBOM</h2>'
            f'<span class="badge">{len(cloud_rows)} resources · {len(sbom_rows)} components</span></div>'
            + _pdf_table(
                ["Provider", "Account", "Region", "Type", "Name / ID", "Public endpoints", "Image"],
                cloud_rows,
            )
            + _pdf_table(
                ["Format", "Component", "Version", "Type", "PURL", "Licenses"],
                sbom_rows,
            )
            + '</section>'
            if cloud_rows or sbom_rows else ""
        )
        + (
            '<section class="section page-section"><div class="section-head"><h2>Imported scanner findings</h2>'
            f'<span class="badge">{len(imported_rows)} normalized findings</span></div>'
            + _pdf_table(
                ["Source", "External ID", "Title", "Severity", "Target", "Owner"],
                imported_rows,
            )
            + '</section>'
            if imported_rows else ""
        )
        + f'<section class="section page-section"><div class="section-head"><h2>Web discovery</h2>'
        f'<span class="badge">{len(web_rows)} pages · {len(form_rows)} forms · {len(web_endpoint_rows)} endpoints</span></div>'
        + _pdf_table(["Page", "Status", "Content type", "Bytes"], web_rows[:80])
        + _pdf_table(["Form page", "Method", "Action", "Inputs"], form_rows[:60])
        + _pdf_table(["Method", "Endpoint", "Kind"], web_endpoint_rows[:60])
        + _pdf_table(["URL", "Status", "Content type"], error_rows)
        + '</section>'
        + (
            f'<section class="section page-section"><div class="section-head"><h2>Manual GET-only verification</h2>'
            f'<span class="badge">{len(verification_rows)} paths</span></div>'
            '<div class="note">Two independent GET samples per explicit path. No redirects, forms, POST bodies, or credentials are retained.</div>'
            + _pdf_table(["URL", "Status", "Stability", "Reproduced observation"], verification_rows)
            +                         _pdf_table(["Kind", "URL", "Observation", "Anon/auth or owner/other"], auth_surface_pdf_rows)
            + '</section>'
            if verification else ""
        )
        + f'<section class="section page-section"><div class="section-head"><h2>Web and DAST findings</h2>'
        f'<span class="badge">{len(alerts)} grouped findings</span></div>'
        f'<div class="note">Repeated passive findings are grouped by rule and parameter. Active findings remain separated by endpoint.</div>'
        + "".join(finding_html)
        + '<div class="footer">Generated locally by srfc. Keep this report private; it may expose infrastructure and application evidence.</div>'
        + "</section></body></html>"
    )


def render_html(report: dict) -> str:
    brand = report_brand(report)
    prioritize_findings(report)
    report["coverage"] = summarize_coverage(report)
    style = files("srfc").joinpath("report.css").read_text(encoding="utf-8")
    script = files("srfc").joinpath("report.js").read_text(encoding="utf-8")
    script_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    encoded_report = base64.b64encode(
        (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode()
    ).decode()
    encoded_csv = base64.b64encode(render_ip_csv(report).encode()).decode()
    summary = report["summary"]
    scope = report["scope"]
    assets = report["assets"]
    ip_inventory = report.get("ip_inventory", build_ip_inventory(report))
    addresses = {entry["address"] for entry in ip_inventory}
    dns_issues = sum(bool(asset["dns_error"]) for asset in assets)
    target = ", ".join(scope["seeds"])
    snapshot = datetime.fromisoformat(report["finished_at"]).strftime("%d %b %Y / %H:%M UTC")
    active = scope["active"]
    mode = ("Synthetic demo" if report.get("demo") else "Isolated local lab" if scope.get("lab")
            else "Authorized DAST" if scope.get("external_dast")
            else "Active checks" if active else "Passive discovery")
    rows = []
    details = []
    for index, asset in enumerate(assets):
        if not asset["addresses"]:
            continue
        observed_ips = sorted(entry["address"] for entry in ip_inventory if asset["host"] in entry["hosts"])
        state = "public" if asset["addresses"] else "dns" if asset["dns_error"] else "excluded"
        label = {"public": "Resolves", "dns": "DNS lookup failed", "excluded": "No public IP"}[state]
        source_label = "Seed + certificates" if "input" in asset["sources"] else "Certificates"
        if "wordlist" in asset["sources"]:
            source_label = "DNS wordlist"
        open_checks = [check for check in asset["checks"] if check["state"] == "open"]
        service_names = sorted({
            check.get("service", {}).get("protocol") or f"tcp/{check['port']}"
            for check in open_checks
        })
        search_text = " ".join(
            [asset["host"], *observed_ips, *asset["sources"], *service_names]
            + [
                f'{item["product"]} {item["version"] or ""}'
                for check in open_checks
                for item in check.get("service", {}).get("software", [])
            ]
        ).lower()
        ip_text = "<br>".join(escape(ip) for ip in observed_ips) or '<span class="muted">Not resolved</span>'
        rows.append(
            f'<tr class="asset-row{" selected" if index == 0 else ""}" '
            f'data-index="{index}" data-state="{state}" data-search="{escape(search_text)}">'
            f'<td><button class="asset-select" type="button" data-index="{index}" '
            f'aria-pressed="{str(index == 0).lower()}"><span class="asset-icon" aria-hidden="true">'
            f'{"S" if "input" in asset["sources"] else "D"}</span>{escape(asset["host"])}</button></td>'
            f'<td><span class="status {state}"><i></i>{label}</span></td>'
            f'<td class="mono ip-cell">{ip_text}</td>'
            f'<td class="source-cell">{source_label}</td>'
            f'<td>{escape(", ".join(service_names)) if asset["checks"] else "Not checked"}</td></tr>'
        )
        endpoint_rows = []
        for check in open_checks:
            service = check.get("service", {})
            nmap = check.get("nmap")
            nmap_note = ""
            if nmap:
                detected = nmap.get("service", {})
                description = " / ".join(str(value) for value in [
                    nmap["status"], nmap.get("state"), detected.get("name"),
                    detected.get("extrainfo"), nmap.get("error"),
                ] if value)
                nmap_note = f'<p class="detail-note">Nmap: {escape(description)}</p>'
                if nmap.get("cpe"):
                    nmap_note += f'<p class="detail-note">Unverified CPE: {escape(", ".join(nmap["cpe"]))}</p>'
            software = ", ".join(
                item["product"] + (f" {item['version']}" if item["version"] else "")
                for item in service.get("software", [])
            )
            endpoint_rows.append(
                f'<div class="endpoint"><div><span class="mono">{escape(check["address"])}:'
                f'{check["port"]}</span><span class="status '
                f'{"public" if check["state"] == "open" else "excluded"}">{escape(check["state"])}</span></div>'
                f'<p>{escape(service.get("protocol") or "Not identified")}'
                f'{" / " + escape(software) if software else ""}</p>'
                + nmap_note +
                '<details><summary>Raw evidence</summary>'
                f'<pre>{escape(json.dumps(check, indent=2, ensure_ascii=False))}</pre></details></div>'
            )
        detail_ips = "".join(f'<div class="ip-value mono">{escape(ip)}</div>' for ip in asset["addresses"])
        extra_ips = sorted(set(observed_ips) - set(asset["addresses"]))
        details.append(
            f'<article class="asset-detail" id="asset-detail-{index}"'
            f'{" hidden" if index else ""}><div class="detail-symbol" aria-hidden="true">D</div>'
            f'<h3>{escape(asset["host"])}</h3><span class="status {state}"><i></i>{label}</span>'
            '<dl><dt>Discovery source</dt>'
            f'<dd>{escape(", ".join(asset["sources"]))}</dd><dt>System resolver addresses</dt>'
            f'<dd>{detail_ips or "None observed"}</dd><dt>Active checks</dt>'
            f'<dd>{escape(asset["active_check_status"].replace("_", " "))}</dd></dl>'
            + (
                '<h4>Additional public DNS addresses</h4>'
                + "".join(f'<div class="ip-value mono">{escape(ip)}</div>' for ip in extra_ips)
                + '<p class="detail-note">Additional observations only. Not added to active checks.</p>'
                if extra_ips else ""
            )
            + (
                f'<div class="notice"><strong>DNS observation</strong><p>{escape(asset["dns_error"])}</p>'
                '<p>A certificate entry does not prove that a host still exists.</p></div>'
                if asset["dns_error"] else ""
            )
            + (
                '<details><summary>Excluded addresses</summary>'
                f'<pre>{escape(json.dumps(asset["excluded_addresses"], indent=2))}</pre></details>'
                if asset["excluded_addresses"] else ""
            )
            + '<h4>Service evidence</h4>'
            + ("".join(endpoint_rows) or '<div class="empty-detail">No active checks performed.<br>'
               'Ports, services and OS are unknown.</div>')
            + '<p class="detail-note">Software versions are unverified remote claims or service fingerprints. '
            'No vulnerability or ownership is implied.</p></article>'
        )
    warning_items = "".join(f"<li>{escape(item)}</li>" for item in report["warnings"])
    limitations = "".join(f"<li>{escape(item)}</li>" for item in report["limitations"])
    deferred = "".join(
        f'<li><span class="mono">{escape(item["host"])}</span> / {escape(", ".join(item["sources"]))}</li>'
        for item in report["deferred_candidates"]
    )
    stat_cards = "".join(
        f'<div class="stat"><span>{label}</span><strong>{value}</strong><small>{note}</small></div>'
        for label, value, note in [
            ("Discovered assets", summary["candidates"], "From seed and public sources"),
            ("Resolving hosts", summary["hosts_with_public_addresses"], f"{dns_issues} DNS lookup failures"),
            ("Unique public IPs", len(addresses),
             f'{sum(entry["family"] == 4 for entry in ip_inventory)} IPv4 / '
             f'{sum(entry["family"] == 6 for entry in ip_inventory)} IPv6'),
            ("Open TCP endpoints", summary["open_tcp_endpoints"] if active else "&mdash;",
             f'{summary["tcp_endpoints_checked"]} endpoints checked' if active else "Not checked in passive mode"),
        ]
    )
    source_rows = "".join(
        '<div class="source-row"><span><i class="source-dot"></i>'
        f'{escape(source["type"].replace("_", " "))}<small>{escape(source.get("domain", ""))}</small></span>'
        f'<span class="status {"public" if source["status"] == "ok" else "dns"}">'
        f'{escape(source["status"])}</span></div>'
        + (f'<p class="source-error">{escape(source["error"])}</p>' if source.get("error") else "")
        for source in report["sources"]
    ) or '<p class="muted">No external certificate source queried.</p>'
    ip_rows = []
    for entry in ip_inventory:
        routing = entry.get("routing") or {}
        registration = entry.get("registration") or {}
        asns = routing.get("asns", [])
        ip_rows.append(
            '<tr>'
            f'<td class="mono">{escape(entry["address"])}<small>IPv{entry["family"]}</small></td>'
            f'<td class="mono">{"<br>".join(escape(host) for host in entry["hosts"])}</td>'
            '<td>' + ("<br>".join(
                f'<span class="asn">AS{item["asn"]}</span> {escape(item["holder"])}'
                for item in asns
            ) or "Not collected")
            + f'<small class="mono">{escape(routing.get("prefix") or "")}</small></td>'
            f'<td>{escape(registration.get("name") or "Not collected")}'
            f'<small>Registration country: {escape(registration.get("country") or "not provided")}</small>'
            f'<small class="mono">{escape(registration.get("startAddress") or "")}'
            f'{" - " + escape(registration["endAddress"]) if registration.get("endAddress") else ""}</small></td>'
            f'<td class="mono">{escape(", ".join(entry.get("reverse_dns", [])) or ("No PTR observed" if entry["enrichment_status"] == "ok" else "Not collected / see source status"))}</td>'
            f'<td>{escape(entry["enrichment_status"])}<details><summary>Sources &amp; evidence</summary>'
            f'<pre>{escape(json.dumps(entry, indent=2, ensure_ascii=False))}</pre></details></td></tr>'
        )
    dns_type_names = {number: name for name, number in DNS_TYPES.items()}
    dns_rows = []
    for query in report.get("dns_records", []):
        for record in query["records"]:
            dns_rows.append(
                f'<tr><td class="mono">{escape(query["host"])}</td>'
                f'<td><span class="asn">{escape(dns_type_names.get(record["type"], record["type"]))}</span></td>'
                f'<td class="dns-value mono">{escape(record["data"])}</td>'
                f'<td>{escape(record["ttl"])}</td></tr>'
            )
    company = report.get("company")
    company_html = ""
    if company:
        contact_rows = "".join(
            f'<tr><td class="mono">{escape(item["email"])}</td><td>{escape(item["source"])}</td>'
            f'<td>{escape(item["confidence"])}</td></tr>'
            for item in company["contacts"]
        )
        registration_rows = "".join(
            f'<tr><td class="mono">{escape(item["domain"])}</td>'
            f'<td>{escape(", ".join(item.get("registrar") or []) or "Not disclosed")}</td>'
            f'<td>{escape(", ".join(str(value) for value in item.get("registration_status", [])) or "Unknown")}</td>'
            f'<td>{escape("Signed" if item.get("dnssec") is True else "Not signed" if item.get("dnssec") is False else "Unknown")}</td>'
            f'<td><a href="{escape(item.get("source", "#"))}" rel="noreferrer">RDAP source</a></td></tr>'
            for item in company["domain_registration"]
            if item.get("status") == "ok"
        )
        company_html = (
            '<section class="info-panel" id="company"><div class="panel-heading">'
            '<h2>Organization &amp; published contacts</h2><span class="subtle">PUBLIC EVIDENCE</span></div>'
            '<p class="panel-note">Website metadata is self-declared. A registrar is not the company. '
            'Only published role mailboxes are included; no inferred addresses or personal contacts.</p>'
            '<h3>Domain registrar (RDAP / WHOIS)</h3>'
            '<div class="table-wrap"><table><thead><tr><th>DOMAIN</th><th>REGISTRAR</th>'
            '<th>REGISTRATION STATUS</th><th>DNSSEC</th><th>SOURCE</th></tr></thead><tbody>'
            + (registration_rows or '<tr><td colspan="5">Registrar not available from RDAP.</td></tr>')
            + '</tbody></table></div>'
            '<div class="table-wrap"><table><thead><tr><th>ROLE MAILBOX</th><th>SOURCE URL</th><th>CONFIDENCE</th>'
            '</tr></thead><tbody>'
            + (contact_rows or '<tr><td colspan="3">No published role mailbox observed'
               + ("." if company["website_enabled"] else "; website collection disabled.") + '</td></tr>')
            + '</tbody></table></div>'
            + "".join(
                f'<details><summary>{label}</summary><pre>'
                f'{escape(json.dumps(company[key], indent=2, ensure_ascii=False))}</pre></details>'
                for label, key in [
                    ("Self-declared organization metadata", "organizations"),
                    ("Domain registration, registrar & DNSSEC", "domain_registration"),
                    ("DMARC / MTA-STS / TLS reporting DNS", "mail_policies"),
                    ("Public pages and collection errors", "websites"),
                ]
            )
            + '</section>'
        )
    cve_rows = "".join(
        f'<tr><td>{escape(package.get("product"))} {escape(package.get("package_version"))}</td>'
        f'<td class="mono">{escape(package.get("asset"))}:{escape(package.get("port"))}</td>'
        f'<td>{escape(", ".join(finding.get("cves") or []) or finding.get("id", ""))}</td>'
        f'<td>{escape(finding.get("severity", "Unknown"))}</td>'
        f'<td>{escape(finding.get("classification", "package_version_match"))}</td>'
        f'<td>{escape(finding.get("applicability", "requires_review"))}</td>'
        f'<td>{escape(finding.get("summary", ""))}</td></tr>'
        for package in report.get("vulnerabilities", [])
        for finding in package.get("vulnerabilities", [])
    )
    cve_html = ""
    if cve_rows:
        cve_html = (
            '<section class="info-panel" id="vulnerabilities"><div class="panel-heading">'
            '<h2>Package / CVE correlation</h2><span class="subtle">EXACT VERSION MATCH</span></div>'
            '<p class="panel-note">OSV package-version matches require local package confirmation and do not establish exploitability.</p>'
            '<div class="table-wrap"><table><thead><tr><th>PACKAGE</th><th>ENDPOINT</th><th>CVE</th>'
            '<th>SEVERITY</th><th>CLASSIFICATION</th><th>APPLICABILITY</th><th>SUMMARY</th></tr></thead><tbody>'
            + cve_rows
            + '</tbody></table></div></section>'
        )
    imported_html_parts = []
    if report.get("cloud_inventory"):
        imported_html_parts.append(
            '<h3>Cloud and container inventory</h3><div class="table-wrap"><table><thead>'
            '<tr><th>PROVIDER</th><th>ACCOUNT</th><th>REGION</th><th>TYPE</th><th>NAME / ID</th>'
            '<th>PUBLIC ENDPOINTS</th><th>IMAGE</th></tr></thead><tbody>'
            + "".join(
                f'<tr><td>{escape(item.get("provider"))}</td><td>{escape(item.get("account"))}</td>'
                f'<td>{escape(item.get("region"))}</td><td>{escape(item.get("type"))}</td>'
                f'<td>{escape(item.get("name") or item.get("id"))}</td>'
                f'<td class="mono">{escape(", ".join(item.get("public_endpoints") or []))}</td>'
                f'<td class="mono">{escape(item.get("image"))}</td></tr>'
                for item in report["cloud_inventory"]
            )
            + '</tbody></table></div>'
        )
    sbom_components = [
        (sbom, component)
        for sbom in report.get("sboms", [])
        for component in sbom.get("components", [])
    ]
    if sbom_components:
        imported_html_parts.append(
            '<h3>SBOM components</h3><div class="table-wrap"><table><thead>'
            '<tr><th>FORMAT</th><th>COMPONENT</th><th>VERSION</th><th>TYPE</th><th>PURL</th><th>LICENSES</th>'
            '</tr></thead><tbody>'
            + "".join(
                f'<tr><td>{escape(sbom.get("format"))}</td><td>{escape(component.get("name"))}</td>'
                f'<td>{escape(component.get("version"))}</td><td>{escape(component.get("type"))}</td>'
                f'<td class="mono">{escape(component.get("purl"))}</td>'
                f'<td>{escape(", ".join(component.get("licenses") or []))}</td></tr>'
                for sbom, component in sbom_components[:500]
            )
            + '</tbody></table></div>'
        )
    imported_findings = report.get("imported_findings") or []
    if imported_findings:
        imported_html_parts.append(
            '<h3>Imported scanner findings</h3><div class="table-wrap"><table><thead>'
            '<tr><th>SOURCE</th><th>ID</th><th>TITLE</th><th>SEVERITY</th><th>TARGET</th><th>OWNER</th>'
            '</tr></thead><tbody>'
            + "".join(
                f'<tr><td>{escape(item.get("source"))}</td><td>{escape(item.get("external_id"))}</td>'
                f'<td>{escape(item.get("title"))}</td><td>{escape(item.get("severity"))}</td>'
                f'<td class="mono">{escape(item.get("target"))}</td>'
                f'<td>{escape(item.get("owner") or "Unassigned")}</td></tr>'
                for item in imported_findings
            )
            + '</tbody></table></div>'
        )
    imported_html = (
        '<section class="info-panel" id="imported"><div class="panel-heading">'
        '<h2>Imported inventory and findings</h2><span class="subtle">DECLARED / NORMALIZED</span></div>'
        + "".join(imported_html_parts)
        + '</section>'
        if imported_html_parts else ""
    )
    web_html = ""
    graph_html = resource_graph(report)
    if report.get("web") or report.get("dast"):
        page_rows = []
        form_rows = []
        referenced_rows = []
        endpoint_rows = []
        external_rows = []
        error_rows = []
        dast = report.get("dast", {})
        broad_lab = report.get("scope", {}).get("lab") and dast.get("profile") == "broad"
        for site in report.get("web", {}).get("sites", []):
            for page in site["pages"]:
                page_rows.append(
                    f'<tr><td class="mono">{escape(page["url"])}</td><td>{escape(page["status"])}</td>'
                    f'<td>{escape(page["content_type"])}</td><td>{escape(page["bytes"])}</td></tr>'
                )
            for form in site.get("forms", site["logins"]):
                form_rows.append(
                    f'<tr><td class="mono">{escape(form["url"])}</td><td class="mono">{escape(form["action"])}</td>'
                    f'<td>{escape(form["method"])}</td><td>'
                    f'{"Password field; values not stored" if broad_lab else "Password field; never submitted"}</td></tr>'
                )
            for referenced in site.get("referenced_urls", []):
                referenced_rows.append(
                    f'<tr><td class="mono">{escape(referenced)}</td><td>Public manifest reference</td></tr>'
                )
            for endpoint in site.get("endpoints", []):
                endpoint_rows.append(
                    f'<tr><td>{escape(endpoint["method"])}</td>'
                    f'<td class="mono">{escape(endpoint["url"])}</td>'
                    f'<td class="mono">{escape(endpoint["source"])}</td>'
                    f'<td>{escape(endpoint["kind"])}</td></tr>'
                )
            for linked in site.get("external_links", []):
                external_rows.append(
                    f'<tr><td class="mono">{escape(linked["url"])}</td>'
                    f'<td class="mono">{escape(linked["source"])}</td>'
                    '<td>Not visited; external origin</td></tr>'
                )
            for problem in site.get("http_errors", []):
                error_rows.append(
                    f'<tr><td class="mono">{escape(problem["url"])}</td>'
                    f'<td><span class="status error">{escape(problem["status"])}</span></td>'
                    f'<td>{escape(problem["content_type"])}</td></tr>'
                )
        active_rules = set(dast.get("engine", {}).get("rules", {}))
        alert_groups = {}
        for item in dast.get("alerts", []):
            active_finding = item["rule_id"] in active_rules
            identity = (
                item["rule_id"],
                item.get("parameter", ""),
                item["request"]["method"] if active_finding else "",
                item["request"]["url"] if active_finding else "",
            )
            if identity not in alert_groups:
                alert_groups[identity] = {
                    **item,
                    "occurrences": item.get("occurrences", 1),
                    "affected_urls": list(item.get("affected_urls") or [item["request"]["url"]])[:20],
                }
                continue
            grouped = alert_groups[identity]
            grouped["occurrences"] += item.get("occurrences", 1)
            for url in item.get("affected_urls") or [item["request"]["url"]]:
                if len(grouped["affected_urls"]) < 20 and url not in grouped["affected_urls"]:
                    grouped["affected_urls"].append(url)
        grouped_alerts = sorted(
            alert_groups.values(),
            key=lambda item: ({"High": 0, "Medium": 1, "Low": 2, "Informational": 3}.get(item["risk"], 4), item["name"]),
        )
        alert_rows = "".join(
            f'<tr><td>{escape(item["name"])}</td><td>{escape(item["risk"])}</td>'
            f'<td>{escape(item["confidence"])}</td><td>{escape(item.get("occurrences", 1))}</td>'
            f'<td class="remediation-cell"><strong>Suggested fix</strong>'
            f'<span class="finding-classification">Unverified scanner alert</span>'
            f'<p>{escape(item.get("remediation") or "Independently validate and remediate.")}</p>'
            f'<small>Autoremediation: not applied — '
            f'{escape(item.get("autoremediation", {}).get("reason") or "manual review required")}</small>'
            f'<small>Priority {escape(item.get("priority_score", "not scored"))}/100 · '
            f'status {escape(item.get("finding_status", "unverified"))}</small>'
            f'<details><summary>Sample and affected URLs</summary>'
            f'<p class="mono">{escape(item["request"]["url"])}</p>'
            + "".join(
                f'<p class="mono">{escape(url)}</p>'
                for url in item.get("affected_urls", [])[1:20]
            )
            + '</details></td></tr>'
            for item in grouped_alerts
        )
        coverage = dast.get("coverage") or {}
        coverage_note = (
            f'<p class="detail-note">Discovery: spider {escape(str(coverage.get("spider", "n/a")))}, '
            f'browser {escape(str(coverage.get("ajax_spider", "n/a")))}, '
            f'OpenAPI {escape(str(coverage.get("openapi", "n/a")))}, '
            f'seeded {escape(str(coverage.get("seeded_urls", 0)))} prioritized URLs '
            f'from {escape(str(coverage.get("candidate_urls", 0)))} candidates. '
            'Command execution and out-of-band callbacks were not enabled.</p>'
            if coverage else ""
        )
        web_html = (
            '<section id="web" class="info-panel"><div class="panel-heading"><h2>Web discovery &amp; DAST</h2>'
            f'<span class="subtle">{"ISOLATED LAB / IN-BAND" if broad_lab else "BOUNDED / NO FORM SUBMISSION"}</span></div>'
            + (
                '<p class="panel-note">Isolated same-origin lab crawl and in-band scanners. '
                'Alerts are not confirmed vulnerabilities. Authenticated business logic can still be missed. '
                'Payloads, cookies and bodies are omitted.</p>'
                if broad_lab else
                '<p class="panel-note">Same-origin GET discovery; external SSO references are not visited. '
                'No JavaScript: SPA forms and DOM-based XSS may be missed. Query values and bodies are omitted.</p>'
            )
            + '<div class="web-tabs" role="tablist" aria-label="Web and DAST views">'
            f'<button type="button" role="tab" class="web-tab active" data-web-tab="pages" '
            f'aria-selected="true">Pages <span>{len(page_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="urls" '
            f'aria-selected="false">URLs <span>{len(referenced_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="endpoints" '
            f'aria-selected="false">Endpoints <span>{len(endpoint_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="forms" '
            f'aria-selected="false">Forms <span>{len(form_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="errors" '
            f'aria-selected="false">HTTP errors <span>{len(error_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="external" '
            f'aria-selected="false">External <span>{len(external_rows)}</span></button>'
            f'<button type="button" role="tab" class="web-tab" data-web-tab="zap" '
            f'aria-selected="false">ZAP <span>{len(grouped_alerts)}</span></button>'
            '<button type="button" role="tab" class="web-tab" data-web-tab="evidence" '
            'aria-selected="false">Evidence</button>'
            '</div><div class="web-screen" data-web-screen="pages"><div class="table-wrap">'
            '<table><thead><tr><th>PAGE</th><th>STATUS</th><th>CONTENT TYPE</th><th>BYTES</th>'
            '</tr></thead><tbody>'
            + ("".join(page_rows) or '<tr><td colspan="4">No pages collected.</td></tr>')
            + '</tbody></table></div></div><div class="web-screen" data-web-screen="forms" hidden>'
            '<h3>Password and registration forms</h3><div class="table-wrap"><table><thead>'
            '<tr><th>PAGE</th><th>ACTION</th><th>METHOD</th><th>OBSERVATION</th></tr></thead><tbody>'
            + ("".join(form_rows) or '<tr><td colspan="4">No static password form observed; not proof of absence.</td></tr>')
            + '</tbody></table></div></div><div class="web-screen" data-web-screen="urls" hidden>'
            '<h3>Manifest and document URLs</h3><div class="table-wrap"><table><thead>'
            '<tr><th>URL</th><th>SOURCE</th></tr></thead><tbody>'
            + ("".join(referenced_rows) or '<tr><td colspan="2">No manifest URLs extracted.</td></tr>')
            + '</tbody></table></div></div><div class="web-screen" data-web-screen="endpoints" hidden>'
            '<h3>JavaScript-discovered endpoints</h3><div class="table-wrap"><table><thead>'
            '<tr><th>METHOD</th><th>URL</th><th>SOURCE</th><th>KIND</th></tr></thead><tbody>'
            + ("".join(endpoint_rows) or '<tr><td colspan="4">No same-origin JavaScript endpoint observed.</td></tr>')
            + '</tbody></table></div></div><div class="web-screen" data-web-screen="errors" hidden>'
            '<h3>HTTP 4xx / 5xx observations</h3><div class="table-wrap"><table><thead>'
            '<tr><th>URL</th><th>STATUS</th><th>CONTENT TYPE</th></tr></thead><tbody>'
            + ("".join(error_rows) or '<tr><td colspan="3">No HTTP error response observed in fetched pages.</td></tr>')
            + '</tbody></table></div></div><div class="web-screen" data-web-screen="external" hidden>'
            '<h3>External references</h3><div class="table-wrap"><table><thead>'
            '<tr><th>URL</th><th>SOURCE PAGE</th><th>OBSERVATION</th></tr></thead><tbody>'
            + ("".join(external_rows) or '<tr><td colspan="3">No external reference recorded.</td></tr>')
            + '</tbody></table></div></div>'
            + (
                f'<div class="web-screen" data-web-screen="zap" hidden><h3>OWASP ZAP / {escape(dast["status"])}</h3>'
                + (
                    f'<p class="panel-note">Authorized seed: '
                    f'<span class="mono">{escape(scope.get("requested_dast_target", dast.get("target", "")))}</span>. '
                    f'Effective target: '
                    f'<span class="mono">{escape(dast.get("target", ""))}</span>. '
                    'Findings below are scanner alerts, not independently confirmed vulnerabilities.</p>'
                    if scope.get("external_dast") else
                    '<p class="panel-note">Isolated local Juice Shop only. Findings below are scanner alerts, '
                    'not independently confirmed vulnerabilities.</p>'
                )
                + '<div class="table-wrap"><table><thead>'
                '<tr><th>RULE</th><th>ENGINE RISK</th><th>ENGINE CONFIDENCE</th>'
                '<th>OCCURRENCES</th><th>ACTION / REMEDIATION</th>'
                '</tr></thead><tbody>'
                + (alert_rows or '<tr><td colspan="5">No selected-rule alert recorded; coverage may be incomplete.</td></tr>')
                + '</tbody></table></div>'
                + coverage_note
                + '</div>'
                if dast else
                '<div class="web-screen" data-web-screen="zap" hidden>'
                '<p class="panel-note">ZAP was not run in this report. Run <span class="mono">srfc zap URL --authorized</span> '
                'separately for an authorized DAST assessment.</p></div>'
            )
            + '<div class="web-screen" data-web-screen="evidence" hidden>'
            '<details open><summary>Scope, external auth references, errors &amp; redacted evidence</summary>'
            f'<pre>{escape(json.dumps({"web": report.get("web"), "dast": dast}, indent=2))}</pre></details></div></section>'
        )
    verification = report.get("verification")
    verification_html = ""
    if verification:
        verification_rows = []
        for observation in verification.get("observations", []):
            classification = observation.get("classification", {})
            findings = []
            if classification.get("csp_missing"):
                findings.append("CSP missing and no meta policy")
            if classification.get("report_only_without_enforcement"):
                findings.append("CSP is report-only without enforcement")
            findings.extend(
                f'Cookie {cookie["name"]} lacks Secure'
                for cookie in classification.get("cookies_without_secure", [])
            )
            verification_rows.append(
                '<tr>'
                f'<td class="mono">{escape(observation["url"])}</td>'
                f'<td>{escape(observation["samples"][0].get("status", ""))}</td>'
                f'<td>{escape("Stable" if classification.get("stable") else "Differed")}</td>'
                f'<td>{escape(", ".join(findings) or "No reproduced configuration issue")}</td>'
                '</tr>'
            )
        auth = verification.get("authentication") or {}
        auth_surface_rows = []
        for observation in verification.get("auth_surface_observations", []):
            if observation["kind"] == "bola_object":
                result = (
                    "Potential cross-account access; manually review"
                    if observation.get("potential_cross_account_access") else
                    "No cross-account 2xx response in this check"
                )
                details = (
                    f'owner={escape(observation.get("owner_status"))}, '
                    f'other={escape(observation.get("other_account_status"))}'
                )
            else:
                result = (
                    "Anonymous/authenticated responses differ"
                    if observation.get("difference") else
                    "Responses did not differ materially"
                )
                details = (
                    f'anonymous={escape(observation.get("anonymous_status"))}, '
                    f'authenticated={escape(observation.get("authenticated_status"))}'
                )
            auth_surface_rows.append(
                f'<tr><td>{escape(observation["kind"])}</td>'
                f'<td class="mono">{escape(observation["url"])}</td>'
                f'<td>{escape(result)}</td><td>{details}</td></tr>'
            )
        verification_html = (
            '<section id="verification" class="info-panel"><div class="panel-heading">'
            '<h2>Manual verification</h2><span class="subtle">GET-ONLY / REDACTED</span></div>'
            '<p class="panel-note">Two independent GET samples per explicit path, no redirects, no form submission, '
            'no JavaScript, and no request bodies. Cookie values and response bodies are not retained.</p>'
            f'<p class="detail-note">Authentication: {escape("validated test session" if auth.get("enabled") else "anonymous")}. '
            f'Headers retained only as names: {escape(", ".join(auth.get("headers", [])) or "none")}.</p>'
            '<div class="table-wrap"><table><thead><tr><th>URL</th><th>STATUS</th><th>STABILITY</th><th>REPRODUCED OBSERVATION</th>'
            '</tr></thead><tbody>'
            + ("".join(verification_rows) or '<tr><td colspan="4">No verification observations.</td></tr>')
            + '</tbody></table></div>'
            + (
                '<h3>Authenticated surface comparison</h3><div class="table-wrap"><table><thead>'
                '<tr><th>KIND</th><th>URL</th><th>OBSERVATION</th><th>STATUS EVIDENCE</th></tr></thead><tbody>'
                + "".join(auth_surface_rows)
                + '</tbody></table></div>'
                if auth_surface_rows else ""
            )
            + f'<details><summary>Redacted sample evidence</summary><pre>{escape(json.dumps(verification, indent=2))}</pre></details>'
            + '</section>'
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        f"style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; img-src data:; "
        'base-uri \'none\'; form-action \'none\'">'
        f'<title>srfc / {escape(target)}</title><style>{style}</style></head><body>'
        '<aside class="sidebar"><a class="brand" href="#overview">'
        + (
            f'<img class="report-brand-logo" src="{escape(brand["data_uri"])}" alt="">'
            if brand else
            '<span class="brand-mark">s</span>srfc'
        )
        + '<span class="brand-label">EXTERNAL SURFACE</span></a>'
        '<div class="workspace"><span class="workspace-icon">S</span><div>Surface workspace'
        '<small>Local inventory</small></div><span class="muted">v1</span></div>'
        '<div class="nav-label">WORKSPACE</div><nav aria-label="Report navigation">'
        '<a class="nav-item active" href="#overview"><span class="nav-icon">/</span>Overview</a>'
        f'<a class="nav-item" href="#inventory"><span class="nav-icon">#</span>Assets<span class="nav-count">{len(assets)}</span></a>'
        f'<a class="nav-item" href="#ip-inventory"><span class="nav-icon">:</span>IP inventory<span class="nav-count">{len(addresses)}</span></a>'
        + ('<a class="nav-item" href="#graph"><span class="nav-icon">G</span>Resource graph</a>' if graph_html else "")
        + '<a class="nav-item" href="#dns-records"><span class="nav-icon">@</span>DNS records</a>'
        + ('<a class="nav-item" href="#company"><span class="nav-icon">C</span>Organization &amp; contacts</a>' if company else "")
        + ('<a class="nav-item" href="#web"><span class="nav-icon">W</span>Web &amp; DAST</a>' if web_html else "")
        + ('<a class="nav-item" href="#vulnerabilities"><span class="nav-icon">!</span>CVE correlation</a>' if cve_html else "")
        + ('<a class="nav-item" href="#imported"><span class="nav-icon">I</span>Imported evidence</a>' if imported_html else "")
        + ('<a class="nav-item" href="#verification"><span class="nav-icon">V</span>Manual verification</a>' if verification_html else "")
        +
        '<a class="nav-item" href="#sources"><span class="nav-icon">~</span>Discovery sources</a>'
        '<a class="nav-item" href="#scope"><span class="nav-icon">+</span>Scope &amp; limits</a>'
        '</nav><div class="nav-label">CURRENT SNAPSHOT</div>'
        f'<div class="snapshot-domain"><i></i>{escape(target)}</div>'
        '<div class="sidebar-bottom"><span class="local-dot"></span> Local report'
        '<p>Point-in-time observations.<br>No background scanning.</p>'
        f'<span class="version">srfc {__version__} / self-contained</span></div></aside>'
        '<main id="overview"><header><div class="breadcrumb">Workspace <span>/</span> External surface</div>'
        f'<div class="header-right"><span class="mode">{mode}</span><span class="avatar">S</span></div></header>'
        '<div class="page"><div class="page-heading"><div><div class="eyebrow">SURFACE INTELLIGENCE</div>'
        '<h1>External surface<span class="title-dot">.</span></h1>'
        f'<p>{"Isolated lab observations" if scope.get("lab") else "Publicly observable assets"} for '
        f'<strong>{escape(target)}</strong>. One snapshot, traceable evidence.</p>'
        '</div><div class="page-actions"><a class="button" download="ip-inventory.csv" '
        f'href="data:text/csv;base64,{encoded_csv}">IP inventory CSV</a>'
        '<a class="button" download="srfc-report.json" '
        f'href="data:application/json;base64,{encoded_report}"><span aria-hidden="true">&#8595;</span> Export JSON</a></div></div>'
        f'<div class="snapshot-line"><span class="snapshot-tag">SNAPSHOT</span>{snapshot}'
        '<span class="snapshot-separator">/</span>No live monitoring</div>'
        f'<section class="stats" aria-label="Discovery summary">{stat_cards}</section>'
        + (
            f'<div class="observation-banner"><span class="banner-icon">!</span><div><strong>'
            f'{len(report["warnings"])} observation warning(s)</strong>'
            '<span>See source and DNS details below. These are not vulnerability findings.</span></div>'
            '<a href="#warnings">View details &#8599;</a></div>'
            if report["warnings"] else ""
        )
        + '<section id="inventory" class="explorer"><div class="resource-panel">'
        '<div class="panel-toolbar"><div class="panel-title">Asset inventory '
        f'<span class="count">{len(assets)}</span></div><label class="search">'
        '<span aria-hidden="true">&#9906;</span><input id="asset-search" type="search" '
        'placeholder="Search assets or IPs..." aria-label="Search assets or IPs"><kbd>/</kbd></label></div>'
        '<div class="filters" role="group" aria-label="Filter assets">'
        '<button class="filter active" type="button" data-filter="all" aria-pressed="true">All assets</button>'
        '<button class="filter" type="button" data-filter="public" aria-pressed="false">Resolving</button>'
        '<button class="filter" type="button" data-filter="dns" aria-pressed="false">DNS lookup failed</button>'
        '</div><div class="table-wrap"><table><thead><tr><th>ASSET</th><th>SYSTEM DNS</th>'
        '<th>PUBLIC ADDRESSES</th><th>SOURCE</th><th>SERVICES</th></tr></thead><tbody>'
        + "".join(rows)
        + '<tr id="empty-results" hidden><td colspan="5">No assets match your search.</td></tr>'
        '</tbody></table></div><div class="table-footer"><span id="visible-count" aria-live="polite">'
        f'{len(assets)} of {len(assets)} assets</span><span>Click an asset to inspect its evidence</span></div></div>'
        '<aside class="inspector" aria-label="Asset details"><div class="inspector-label">ASSET DETAILS</div>'
        + "".join(details)
        + '<p id="no-selection" class="empty-detail" hidden>No matching asset selected.</p>'
        '</aside></section>'
        '<section id="ip-inventory" class="info-panel inventory-section"><div class="panel-heading">'
        f'<h2>IP inventory <span class="count">{len(addresses)}</span></h2>'
        '<span class="subtle">DEDUPLICATED / OBSERVED RELATIONSHIPS</span></div>'
        '<p class="panel-note">System resolver and public DNS observations are combined here. '
        'Network registration and ASN identify the network, not the owner of the website or an origin server. '
        'Registered ranges are context only, not scan targets.</p>'
        '<div class="table-wrap"><table><thead><tr><th>PUBLIC IP</th><th>OBSERVED HOSTS</th>'
        '<th>ASN / ANNOUNCED PREFIX</th><th>NETWORK REGISTRATION</th><th>REVERSE DNS</th>'
        '<th>ENRICHMENT</th></tr></thead><tbody>'
        + ("".join(ip_rows) or '<tr><td colspan="6">No public addresses observed.</td></tr>')
        + '</tbody></table></div></section>'
        '<section id="dns-records" class="info-panel"><div class="panel-heading"><h2>DNS records</h2>'
        '<span class="subtle">GOOGLE PUBLIC DNS / SEEDS AND SUBDOMAINS</span></div>'
        '<p class="panel-note">MX, NS and CNAME may identify third-party dependencies. '
        'They are not automatically authorized scan targets.</p>'
        '<div class="table-wrap"><table><thead><tr><th>QUERY NAME</th><th>TYPE</th><th>VALUE</th><th>TTL (S)</th>'
        '</tr></thead><tbody>'
        + ("".join(dns_rows) or '<tr><td colspan="4">No supplemental DNS records collected. See source status.</td></tr>')
        + '</tbody></table></div></section>'
        + company_html
        + (f'<section class="info-panel" id="graph">{graph_html}</section>' if graph_html else "")
        + cve_html
        + imported_html
        + web_html
        + verification_html
        +
        '<div class="lower-grid"><section class="info-panel" id="sources">'
        '<div class="panel-heading"><h2>Discovery sources</h2><span class="subtle">PROVENANCE</span></div>'
        + f'<div class="source-list">{source_rows}</div>'
        + '<p class="panel-note">Certificate history is a discovery lead, not proof of a currently reachable service.</p>'
        '</section><section class="info-panel" id="scope"><div class="panel-heading">'
        '<h2>Scope &amp; limits</h2><span class="subtle">EXPLICIT BOUNDARIES</span></div>'
        f'<p class="scope-target mono">{escape(target)}</p>'
        '<p class="panel-note">No IP-range expansion. Built-in HTTP checks do not follow redirects. '
        'Non-public IPs are excluded.</p>'
        '<details><summary>Full scope and settings</summary>'
        f'<pre>{escape(json.dumps(scope, indent=2))}</pre></details></section></div>'
        '<section class="info-panel" id="warnings"><div class="panel-heading"><h2>Observation log</h2>'
        f'<span class="subtle">{len(report["warnings"])} WARNINGS</span></div>'
        f'<ul class="log-list">{warning_items or "<li>No warnings reported.</li>"}</ul></section>'
        '<details class="info-panel"><summary>Discovered but deferred by host limit '
        f'({summary.get("deferred_hosts", 0)})</summary><ul>{deferred or "<li>None.</li>"}</ul></details>'
        f'<details class="info-panel"><summary>Coverage &amp; limitations</summary><ul>{limitations}</ul></details>'
        '<footer><span>srfc / external surface inventory</span>'
        '<span>Observations, not a vulnerability assessment.</span></footer></div></main>'
        f'<script data-srfc>{script}</script></body></html>'
    )


def atomic_write(path: Path, text: str) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".srfc-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(text)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_reports(report: dict, directory: Path) -> None:
    prioritize_findings(report)
    report["coverage"] = summarize_coverage(report)
    directory.mkdir(parents=True, exist_ok=True)
    atomic_write(directory / "report.json", json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    atomic_write(directory / "report.html", render_html(report))
    atomic_write(directory / "ip-inventory.csv", render_ip_csv(report))


def export_reports(report: dict, directory: Path, include_pdf: bool = True) -> None:
    save_reports(report, directory)
    if include_pdf:
        with tempfile.TemporaryDirectory(prefix="srfc-pdf-document-") as temporary:
            print_html = Path(temporary) / "report-print.html"
            print_html.write_text(render_pdf_html(report), encoding="utf-8")
            export_pdf(print_html, directory / "report.pdf")
