import base64
import csv
import hashlib
import html
import io
import json
import os
import copy
import shutil
import subprocess
import tempfile
from datetime import datetime
from importlib.resources import files
from pathlib import Path

from . import __version__
from .enrich import DNS_TYPES, build_ip_inventory


def escape(value: object) -> str:
    return html.escape(str(value), quote=True)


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


def merge_reports(base: dict, additions: dict) -> dict:
    merged = copy.deepcopy(base)
    base_hosts = {_public_host(host) for host in merged.get("scope", {}).get("seeds", [])}
    addition_hosts = {_public_host(host) for host in additions.get("scope", {}).get("seeds", [])}
    if base_hosts and addition_hosts and not base_hosts.intersection(addition_hosts):
        raise ValueError("Reports target different authorized sites")
    for key in ("dast", "web"):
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


def render_html(report: dict) -> str:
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
        for check in asset["checks"]:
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
    web_html = ""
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
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        f"style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; "
        'base-uri \'none\'; form-action \'none\'">'
        f'<title>srfc / {escape(target)}</title><style>{style}</style></head><body>'
        '<aside class="sidebar"><a class="brand" href="#overview"><span class="brand-mark">s</span>'
        'srfc<span class="brand-label">EXTERNAL SURFACE</span></a>'
        '<div class="workspace"><span class="workspace-icon">S</span><div>Surface workspace'
        '<small>Local inventory</small></div><span class="muted">v1</span></div>'
        '<div class="nav-label">WORKSPACE</div><nav aria-label="Report navigation">'
        '<a class="nav-item active" href="#overview"><span class="nav-icon">/</span>Overview</a>'
        f'<a class="nav-item" href="#inventory"><span class="nav-icon">#</span>Assets<span class="nav-count">{len(assets)}</span></a>'
        f'<a class="nav-item" href="#ip-inventory"><span class="nav-icon">:</span>IP inventory<span class="nav-count">{len(addresses)}</span></a>'
        '<a class="nav-item" href="#dns-records"><span class="nav-icon">@</span>DNS records</a>'
        + ('<a class="nav-item" href="#company"><span class="nav-icon">C</span>Organization &amp; contacts</a>' if company else "")
        + ('<a class="nav-item" href="#web"><span class="nav-icon">W</span>Web &amp; DAST</a>' if web_html else "")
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
        + web_html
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
    directory.mkdir(parents=True, exist_ok=True)
    atomic_write(directory / "report.json", json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    atomic_write(directory / "report.html", render_html(report))
    atomic_write(directory / "ip-inventory.csv", render_ip_csv(report))


def export_reports(report: dict, directory: Path, include_pdf: bool = True) -> None:
    save_reports(report, directory)
    if include_pdf:
        export_pdf(directory / "report.html", directory / "report.pdf")
