"""Build an explicitly synthetic, offline report for the public website."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from srfc.report import save_reports


def demo_report():
    rows = [
        ("acme.example", ["203.0.113.10", "2001:db8::10"], ["input", "synthetic_fixture"]),
        ("api.acme.example", ["203.0.113.10"], ["synthetic_fixture"]),
        ("docs.acme.example", ["198.51.100.24"], ["synthetic_fixture"]),
        ("mail.acme.example", ["198.51.100.24"], ["synthetic_fixture"]),
        ("old.acme.example", [], ["synthetic_fixture"]),
        ("status.acme.example", ["203.0.113.10"], ["synthetic_fixture"]),
    ]
    assets = []
    for host, addresses, sources in rows:
        checks = []
        if addresses:
            checks.append({
                "address": addresses[0], "port": 443, "transport": "tcp",
                "state": "open", "error": None,
                "http": {"scheme": "https", "method": "HEAD", "path": "/", "status": 200,
                         "headers": [{"name": "Server", "value": "example-server/1.0"}]},
                "service": {"protocol": "https", "software": [{
                    "product": "example-server", "version": "1.0",
                    "source": "synthetic fixture", "confidence": "unverified_remote_claim",
                }]},
            })
            if host == "api.acme.example":
                checks[0]["nmap"] = {
                    "status": "synthetic", "state": "open", "source": "synthetic_fixture",
                    "service": {"name": "http", "tunnel": "ssl", "method": "probed",
                                "product": "example-server", "version": "1.0"},
                    "cpe": ["cpe:/a:example:example-server:1.0"],
                }
        assets.append({
            "host": host, "sources": sources, "addresses": addresses,
            "excluded_addresses": [], "dns_error": None if addresses else "Synthetic example: no DNS answer",
            "checks": checks, "active_check_status": "completed" if addresses else "no_public_address",
        })
    inventory = []
    for address, family, asn, prefix in [
        ("203.0.113.10", 4, 64496, "203.0.113.0/24"),
        ("198.51.100.24", 4, 64497, "198.51.100.0/24"),
        ("2001:db8::10", 6, 64496, "2001:db8::/32"),
    ]:
        inventory.append({
            "address": address, "family": family,
            "hosts": [host for host, addresses, _ in rows if address in addresses],
            "address_sources": ["synthetic_fixture"],
            "routing": {"prefix": prefix, "announced": None,
                        "asns": [{"asn": asn, "holder": "Example network (synthetic)"}],
                        "source": "synthetic_fixture"},
            "registration": {"name": "EXAMPLE-NETWORK", "country": None,
                             "startAddress": address, "endAddress": address,
                             "source": "synthetic_fixture"},
            "reverse_dns": [], "enrichment_status": "demo", "errors": [],
        })
    records = [
        {"name": "acme.example", "type": 1, "ttl": 300, "data": "203.0.113.10"},
        {"name": "acme.example", "type": 28, "ttl": 300, "data": "2001:db8::10"},
        {"name": "acme.example", "type": 15, "ttl": 300, "data": "10 mail.acme.example."},
        {"name": "acme.example", "type": 2, "ttl": 3600, "data": "ns1.dns.example."},
        {"name": "acme.example", "type": 6, "ttl": 1800,
         "data": "ns1.dns.example. hostmaster.dns.example. 42 10000 2400 604800 1800"},
    ]
    return {
        "schema_version": 1, "demo": True,
        "started_at": "2026-01-01T10:00:00+00:00", "finished_at": "2026-01-01T10:00:08+00:00",
        "scope": {"seeds": ["acme.example"], "active": True, "include_discovered": True,
                  "ports": [443], "tls_ports": [443], "max_hosts": 100, "workers": 4,
                  "timeout_seconds": 5, "certificate_transparency": False, "wordlist_labels": [],
                  "public_enrichment": False, "synthetic": True},
        "summary": {"candidates": len(assets), "hosts_inspected": len(assets),
                    "hosts_with_public_addresses": 5, "tcp_endpoints_checked": 5,
                    "open_tcp_endpoints": 5, "closed_tcp_endpoints": 0,
                    "no_response_tcp_endpoints": 0, "deferred_hosts": 0,
                    "unique_public_ips": 3, "dns_record_count": len(records),
                    "published_role_mailboxes": 1},
        "sources": [{"type": "synthetic_fixture", "domain": "acme.example", "status": "demo"}],
        "assets": assets, "ip_inventory": inventory, "deferred_candidates": [],
        "dns_records": [{"host": "acme.example", "query_type": kind, "status": "ok",
                         "source": "synthetic_fixture",
                         "records": [row for row in records if row["type"] == number]}
                        for kind, number in [("A", 1), ("AAAA", 28), ("MX", 15), ("NS", 2), ("SOA", 6)]],
        "company": {"domain_registration": [], "mail_policies": [],
                    "websites": [], "website_enabled": False,
                    "organizations": [{"name": "Acme (synthetic example)", "source": "synthetic_fixture",
                                       "confidence": "illustrative_data_only"}],
                    "contacts": [{"email": "security@acme.example", "source": "synthetic_fixture",
                                  "confidence": "illustrative_data_only"}]},
        "warnings": ["SYNTHETIC DEMO: all assets, addresses, products, contacts and results are fabricated. No target was contacted."],
        "limitations": [
            "This is an offline product demonstration, not an assessment of a real organization.",
            "The example uses documentation-only IP ranges and the reserved .example namespace.",
            "Simulated port and service results are included only to demonstrate report interactions.",
            "The real CLI does not guarantee complete discovery, origin identification or verified software versions.",
        ],
    }


if __name__ == "__main__":
    destination = ROOT / "docs" / "demo"
    save_reports(demo_report(), destination)
    (destination / "report.html").replace(destination / "index.html")
    print(f"Built synthetic demo: {destination.relative_to(ROOT)}/index.html")
