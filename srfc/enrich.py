import concurrent.futures
import http.client
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import __version__


DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "CAA": 257, "SOA": 6}
SOURCE_ERRORS = (OSError, ValueError, http.client.HTTPException)
MAX_ENRICHED_IPS = 100


def fetch_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": f"srfc/{__version__}"})
    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(2 * 1024 * 1024 + 1)
            break
        except urllib.error.HTTPError as exc:
            if attempt or exc.code not in {502, 503, 504}:
                raise
            time.sleep(0.5)
    if len(body) > 2 * 1024 * 1024:
        raise ValueError("Public source response exceeds 2 MiB")
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object from the public source")
    return data


def query_dns(host: str, record_type: str, timeout: float) -> dict:
    query = urllib.parse.urlencode({"name": host, "type": record_type})
    url = f"https://dns.google/resolve?{query}"
    result = {"host": host, "query_type": record_type, "source": url, "records": []}
    try:
        data = fetch_json(url, timeout)
        status = data.get("Status")
        if status not in {0, 3}:
            raise ValueError(f"DNS response status {status!r}")
        answers = data.get("Answer", [])
        if not isinstance(answers, list) or any(
            not isinstance(row, dict)
            or not isinstance(row.get("data"), str)
            or not isinstance(row.get("type"), int)
            or not isinstance(row.get("name"), str)
            for row in answers
        ):
            raise ValueError("Invalid DNS answer shape")
        for row in answers:
            if row["type"] in {1, 28}:
                address = ipaddress.ip_address(row["data"])
                if address.version != (4 if row["type"] == 1 else 6):
                    raise ValueError("DNS address family does not match record type")
        result.update({
            "status": "nxdomain" if status == 3 else "ok",
            "records": [
                {"name": row["name"].rstrip("."), "type": row["type"],
                 "ttl": row.get("TTL"), "data": row["data"]}
                for row in answers
            ],
        })
    except SOURCE_ERRORS as exc:
        result.update({"status": "error", "error": str(exc)})
    return result


def build_ip_inventory(report: dict) -> list[dict]:
    from .core import public_address

    entries = {}

    def add(address: str, host: str, source: str) -> None:
        parsed = ipaddress.ip_address(address)
        if not public_address(str(parsed)):
            return
        entry = entries.setdefault(str(parsed), {
            "address": str(parsed), "family": parsed.version, "hosts": set(),
            "address_sources": set(), "routing": None, "registration": None,
            "reverse_dns": [], "enrichment_status": "disabled", "errors": [],
        })
        entry["hosts"].add(host)
        entry["address_sources"].add(source)

    for asset in report["assets"]:
        for address in asset["addresses"]:
            add(address, asset["host"], "system_resolver")
    for query in report.get("dns_records", []):
        if query["query_type"] not in {"A", "AAAA"}:
            continue
        for record in query["records"]:
            if record["type"] in {1, 28}:
                add(record["data"], query["host"], "Google Public DNS")
    for entry in entries.values():
        entry["hosts"] = sorted(entry["hosts"])
        entry["address_sources"] = sorted(entry["address_sources"])
    return sorted(entries.values(), key=lambda entry: (entry["family"], int(ipaddress.ip_address(entry["address"]))))


def enrich_ip(entry: dict, timeout: float) -> dict:
    address = entry["address"]
    query = urllib.parse.urlencode({"resource": address})
    routing_url = f"https://stat.ripe.net/data/prefix-overview/data.json?{query}"
    try:
        response = fetch_json(routing_url, timeout)
        data = response.get("data")
        if response.get("status") != "ok" or not isinstance(data, dict):
            raise ValueError("Unexpected RIPEstat routing response")
        if not isinstance(data.get("asns"), list) or not isinstance(data.get("resource"), str):
            raise ValueError("Missing routing prefix or ASN list")
        if ipaddress.ip_address(address) not in ipaddress.ip_network(data["resource"]):
            raise ValueError("Routing prefix does not contain the queried address")
        if any(not isinstance(item, dict) or not isinstance(item.get("asn"), int)
               or not isinstance(item.get("holder"), str) for item in data["asns"]):
            raise ValueError("Invalid routing ASN shape")
        entry["routing"] = {
            "prefix": data["resource"], "announced": data.get("announced"),
            "asns": [{"asn": item["asn"], "holder": item["holder"]} for item in data["asns"]],
            "observed_at": data.get("query_time"), "source": routing_url,
            "source_messages": response.get("messages", []),
        }
    except SOURCE_ERRORS as exc:
        entry["errors"].append({"source": routing_url, "error": str(exc)})
    rdap_url = f"https://rdap.org/ip/{urllib.parse.quote(address, safe=':')}"
    try:
        data = fetch_json(rdap_url, timeout)
        if not isinstance(data.get("startAddress"), str) or not isinstance(data.get("endAddress"), str):
            raise ValueError("Missing RDAP address range")
        parsed = ipaddress.ip_address(address)
        start = ipaddress.ip_address(data["startAddress"])
        end = ipaddress.ip_address(data["endAddress"])
        if start.version != parsed.version or end.version != parsed.version or not start <= parsed <= end:
            raise ValueError("RDAP range does not contain the queried address")
        entry["registration"] = {
            key: data.get(key) for key in
            ("name", "handle", "country", "startAddress", "endAddress", "type")
        }
        entry["registration"]["source"] = rdap_url
    except SOURCE_ERRORS as exc:
        entry["errors"].append({"source": rdap_url, "error": str(exc)})
    reverse = query_dns(ipaddress.ip_address(address).reverse_pointer, "PTR", timeout)
    entry["reverse_dns"] = [
        row["data"].rstrip(".") for row in reverse["records"] if row["type"] == 12
    ]
    entry["reverse_dns_source"] = reverse["source"]
    if reverse["status"] == "error":
        entry["errors"].append({"source": reverse["source"], "error": reverse["error"]})
    entry["enrichment_status"] = "partial" if entry["errors"] else "ok"
    return entry


def enrich_report(report: dict, timeout: float, workers: int, progress=None) -> None:
    from .core import is_ip

    if progress:
        progress("Collecting public DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA)")
    tasks = [
        (seed, record_type) for seed in report["scope"]["seeds"]
        if not is_ip(seed) for record_type in DNS_TYPES
    ]
    tasks.extend(
        (asset["host"], record_type)
        for asset in report["assets"][:100]
        if asset["host"] not in report["scope"]["seeds"] and not is_ip(asset["host"])
        for record_type in ("A", "AAAA", "CNAME")
    )
    if len(report["assets"]) > 100:
        report["warnings"].append("Supplemental subdomain DNS enrichment limited to the first 100 inspected hosts")
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, 8)) as pool:
        report["dns_records"] = list(pool.map(
            lambda task: query_dns(*task, timeout), tasks
        ))
        report["ip_inventory"] = build_ip_inventory(report)
        if progress:
            progress(f"Enriching {min(len(report['ip_inventory']), MAX_ENRICHED_IPS)} unique public IPs")
        enriched = list(pool.map(
            lambda entry: enrich_ip(entry, timeout),
            report["ip_inventory"][:MAX_ENRICHED_IPS],
        ))
    report["ip_inventory"][:len(enriched)] = enriched
    for entry in report["ip_inventory"][MAX_ENRICHED_IPS:]:
        entry["enrichment_status"] = "deferred"
    if len(report["ip_inventory"]) > MAX_ENRICHED_IPS:
        report["warnings"].append(f"IP enrichment limited to {MAX_ENRICHED_IPS}; remaining addresses retained without enrichment")
    for query in report["dns_records"]:
        report["sources"].append({
            "type": "public_dns", "domain": f"{query['host']} {query['query_type']}",
            "status": "error" if query["status"] == "error" else "ok",
            **({"error": query["error"]} if query["status"] == "error" else {}),
        })
        if query["status"] == "error":
            report["warnings"].append(f"Public DNS {query['host']} {query['query_type']}: {query['error']}")
    for entry in report["ip_inventory"]:
        for error in entry["errors"]:
            report["warnings"].append(f"IP enrichment {entry['address']}: {error['error']} ({error['source']})")
    report["summary"]["unique_public_ips"] = len(report["ip_inventory"])
    report["summary"]["dns_record_count"] = sum(len(query["records"]) for query in report["dns_records"])
    report["scope"]["public_enrichment"] = True
    report["limitations"].extend([
        "Public DNS answers may differ from the system resolver; both sources are preserved.",
        "ASN and registered network holder do not prove asset ownership or reveal an origin server.",
        "RDAP country is registration metadata, not verified server geolocation.",
        "MX/NS/CNAME dependencies are recorded but never automatically added to active scan scope.",
    ])
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
