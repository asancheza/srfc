from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable

from . import __version__


USER_AGENT = f"srfc/{__version__}"
SOURCE_LIMIT = 5 * 1024 * 1024
PRODUCT_VERSION = re.compile(r"\b([A-Za-z][A-Za-z0-9._+-]*)/([0-9][A-Za-z0-9._+~:-]*)")


def normalize_host(value: str) -> str:
    value = value.strip().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        name = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid domain: {value!r}") from exc
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or all(label.isdigit() for label in labels)
        or any(
            not label
            or len(label) > 63
            or not label[0].isalnum()
            or not label[-1].isalnum()
            or any(not (char.isalnum() or char == "-") for char in label)
            for label in labels
        )
    ):
        raise ValueError(f"Expected a domain or IP, not a URL/range: {value!r}")
    return name


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def in_scope(host: str, seeds: list[str]) -> bool:
    return any(
        host == seed or (not is_ip(seed) and host.endswith("." + seed))
        for seed in seeds
    )


def public_address(address: str) -> bool:
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return public_address(str(parsed.ipv4_mapped))
    return (
        parsed.is_global
        and not parsed.is_multicast
        and not parsed.is_reserved
        and not (isinstance(parsed, ipaddress.IPv6Address) and parsed.is_site_local)
    )


def certificate_names(seed: str, timeout: float) -> list[str]:
    query = urllib.parse.urlencode({"q": f"%.{seed}", "output": "json"})
    request = urllib.request.Request(
        f"https://crt.sh/?{query}", headers={"User-Agent": USER_AGENT}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(SOURCE_LIMIT + 1)
    if len(data) > SOURCE_LIMIT:
        raise ValueError("Certificate source response exceeded 5 MiB; discovery is incomplete")
    rows = json.loads(data)
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("name_value"), str)
        for row in rows
    ):
        raise ValueError("Unexpected certificate source response")
    names = set()
    for row in rows:
        for raw in row["name_value"].splitlines():
            # A wildcard is evidence of a namespace, not of a live wildcard host.
            if raw.startswith("*."):
                continue
            try:
                host = normalize_host(raw)
            except ValueError:
                continue
            if in_scope(host, [seed]):
                names.add(host)
    return sorted(names)


def resolve_host(host: str, sources: list[str]) -> dict:
    asset = {
        "host": host,
        "sources": sources,
        "addresses": [],
        "excluded_addresses": [],
        "dns_error": None,
        "checks": [],
    }
    try:
        addresses = (
            [host] if is_ip(host)
            else sorted({entry[4][0] for entry in socket.getaddrinfo(
                host, None, type=socket.SOCK_STREAM
            )})
        )
        for address in addresses:
            if public_address(address):
                asset["addresses"].append(address)
            else:
                asset["excluded_addresses"].append({
                    "address": address, "reason": "Not a globally routable address"
                })
    except OSError as exc:
        asset["dns_error"] = str(exc)
    return asset


def dial(address: str, port: int, timeout: float) -> socket.socket:
    # Pin every connection to the already checked address, including HTTP/TLS.
    if not public_address(address):
        raise ValueError("Connections to non-public addresses are forbidden")
    return socket.create_connection((address, port), timeout=timeout)


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self) -> None:
        self.sock = dial(self.address, self.port, self.timeout)


class PinnedHTTPSConnection(PinnedHTTPConnection):
    def connect(self) -> None:
        raw = dial(self.address, self.port, self.timeout)
        try:
            self.sock = ssl.create_default_context().wrap_socket(
                raw, server_hostname=self.host
            )
        except (OSError, ValueError):
            raw.close()
            raise


def inspect_http(
    host: str, address: str, port: int, timeout: float, tls: bool
) -> dict:
    connection_type = PinnedHTTPSConnection if tls else PinnedHTTPConnection
    connection = connection_type(host, address, port, timeout)
    result = {"scheme": "https" if tls else "http", "method": "HEAD", "path": "/"}
    try:
        connection.connect()
        if tls:
            cert = connection.sock.getpeercert()
            result["tls"] = {
                "version": connection.sock.version(),
                "cipher": connection.sock.cipher(),
                "certificate": cert,
                "certificate_verified": True,
            }
        connection.request("HEAD", "/", headers={"User-Agent": USER_AGENT})
        response = connection.getresponse()
        # Do not follow redirects: the Location may point outside the authorized scope.
        result.update({
            "status": response.status,
            "headers": [
                {"name": name, "value": value}
                for name, value in response.getheaders()
                if name.lower() != "set-cookie"
            ],
        })
    except (OSError, http.client.HTTPException, ValueError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()
    return result


def service_evidence(check: dict) -> dict:
    evidence = {"protocol": None, "software": []}
    http = check.get("http", {})
    if "status" in http:
        evidence["protocol"] = http["scheme"]
        for header in http["headers"]:
            if header["name"].lower() not in {"server", "x-powered-by"}:
                continue
            products = PRODUCT_VERSION.findall(header["value"])
            if not products and re.fullmatch(r"[A-Za-z][A-Za-z0-9._+-]*", header["value"]):
                products = [(header["value"], None)]
            for product, version in products:
                evidence["software"].append({
                    "product": product,
                    "version": version,
                    "source": f"HTTP {header['name']}",
                    "confidence": "unverified_remote_claim",
                })
    banner = check.get("banner", "")
    ssh = re.search(r"(?m)^SSH-([0-9]+\.[0-9]+)-([^\r\n ]+)", banner)
    if ssh:
        evidence["protocol"] = "ssh"
        evidence["protocol_version"] = ssh[1]
        product, separator, version = ssh[2].partition("_")
        evidence["software"].append({
            "product": product,
            "version": version if separator else None,
            "source": "SSH greeting",
            "confidence": "unverified_remote_claim",
        })
    return evidence


def inspect_port(
    host: str, address: str, port: int, timeout: float, tls_ports: set[int]
) -> dict:
    result = {
        "address": address,
        "port": port,
        "transport": "tcp",
        "state": "unknown",
        "error": None,
    }
    try:
        with dial(address, port, timeout):
            result["state"] = "open"
    except ConnectionRefusedError:
        result["state"] = "closed"
    except TimeoutError:
        result["state"] = "no_response"
    except OSError as exc:
        result["state"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
    if result["state"] != "open":
        return result
    if port in tls_ports or port in {80, 8000, 8080, 8888}:
        result["http"] = inspect_http(host, address, port, timeout, port in tls_ports)
    else:
        try:
            with dial(address, port, timeout) as connection:
                result["banner"] = connection.recv(1024).decode("utf-8", errors="replace")
        except TimeoutError:
            result["banner_note"] = "No unsolicited banner within the timeout"
        except OSError as exc:
            result["banner_error"] = f"{type(exc).__name__}: {exc}"
    result["service"] = service_evidence(result)
    return result


def inventory(
    seeds: list[str],
    *,
    active: bool,
    include_discovered: bool,
    ports: list[int],
    tls_ports: set[int],
    timeout: float,
    workers: int,
    max_hosts: int,
    use_ct: bool,
    labels: list[str],
    progress: Callable[[str], None] | None = None,
) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    candidates = {seed: {"input"} for seed in seeds}
    warnings = []
    sources = []
    for seed in seeds:
        if is_ip(seed):
            continue
        if use_ct:
            if progress:
                progress(f"Discovering certificate names for {seed}")
            source = {"type": "certificate_transparency", "domain": seed, "status": "ok"}
            try:
                for host in certificate_names(seed, timeout):
                    candidates.setdefault(host, set()).add("certificate_transparency")
            except (OSError, urllib.error.URLError, ValueError, http.client.HTTPException) as exc:
                source.update({"status": "error", "error": str(exc)})
                warnings.append(f"Certificate discovery failed for {seed}: {exc}")
            sources.append(source)
        for label in labels:
            host = normalize_host(f"{label}.{seed}")
            candidates.setdefault(host, set()).add("wordlist")
    ordered = list(dict.fromkeys(seeds)) + sorted(set(candidates) - set(seeds))
    deferred = []
    if len(ordered) > max_hosts:
        warnings.append(
            f"Host limit reached: inspecting {max_hosts} of {len(ordered)} candidates"
        )
        deferred = [
            {"host": host, "sources": sorted(candidates[host]), "reason": "host_limit"}
            for host in ordered[max_hosts:]
        ]
        ordered = ordered[:max_hosts]
    if progress:
        progress(f"Resolving {len(ordered)} of {len(candidates)} candidates")
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        assets = list(pool.map(
            lambda host: resolve_host(host, sorted(candidates[host])), ordered
        ))
        for asset in assets:
            if not active:
                asset["active_check_status"] = "disabled"
            elif asset["host"] not in seeds and not include_discovered:
                asset["active_check_status"] = "not_authorized_for_discovery"
            elif not asset["addresses"]:
                asset["active_check_status"] = "no_public_address"
            else:
                asset["active_check_status"] = "completed"
        if active:
            endpoint_count = sum(
                len(asset["addresses"]) * len(ports)
                for asset in assets if asset["active_check_status"] == "completed"
            )
            if progress:
                progress(f"Checking {endpoint_count} scoped TCP endpoints with {workers} workers")
            tasks = (
                (asset, address, port)
                for asset in assets
                if asset["host"] in seeds or include_discovered
                for address in asset["addresses"]
                for port in ports
            )
            pending = {}
            exhausted = False
            while pending or not exhausted:
                while len(pending) < workers and not exhausted:
                    task = next(tasks, None)
                    if task is None:
                        exhausted = True
                    else:
                        asset, address, port = task
                        future = pool.submit(
                            inspect_port, asset["host"], address, port, timeout, tls_ports
                        )
                        pending[future] = asset
                if pending:
                    done, _ = concurrent.futures.wait(
                        pending, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for future in done:
                        pending.pop(future)["checks"].append(future.result())
    for asset in assets:
        asset["checks"].sort(key=lambda check: (check["address"], check["port"]))
        if asset["dns_error"]:
            warnings.append(f"DNS failed for {asset['host']}: {asset['dns_error']}")
        if asset["excluded_addresses"]:
            warnings.append(
                f"Excluded non-public addresses for {asset['host']}: "
                + ", ".join(item["address"] for item in asset["excluded_addresses"])
            )
        for check in asset["checks"]:
            if check["error"]:
                warnings.append(
                    f"{asset['host']} {check['address']}:{check['port']}: {check['error']}"
                )
            http_error = check.get("http", {}).get("error")
            if http_error:
                warnings.append(
                    f"HTTP/TLS inspection failed for {asset['host']}:{check['port']}: {http_error}"
                )
            if check.get("banner_error"):
                warnings.append(
                    f"Banner inspection failed for {asset['host']}:{check['port']}: "
                    f"{check['banner_error']}"
                )
    return {
        "schema_version": 1,
        "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "scope": {
            "seeds": seeds,
            "active": active,
            "include_discovered": include_discovered,
            "ports": ports if active else [],
            "tls_ports": sorted(tls_ports) if active else [],
            "max_hosts": max_hosts,
            "workers": workers,
            "timeout_seconds": timeout,
            "certificate_transparency": use_ct,
            "wordlist_labels": labels,
        },
        "summary": {
            "candidates": len(candidates),
            "hosts_inspected": len(assets),
            "hosts_with_public_addresses": sum(bool(a["addresses"]) for a in assets),
            "tcp_endpoints_checked": sum(len(a["checks"]) for a in assets),
            "open_tcp_endpoints": sum(
                c["state"] == "open" for a in assets for c in a["checks"]
            ),
            "closed_tcp_endpoints": sum(
                c["state"] == "closed" for a in assets for c in a["checks"]
            ),
            "no_response_tcp_endpoints": sum(
                c["state"] == "no_response" for a in assets for c in a["checks"]
            ),
            "deferred_hosts": len(deferred),
        },
        "sources": sources,
        "assets": assets,
        "deferred_candidates": deferred,
        "warnings": warnings,
        "limitations": [
            "A point-in-time inventory, not an exhaustive asset list or a vulnerability scan.",
            "Certificate names and DNS do not prove ownership; CDN/shared IP ranges are never expanded.",
            "Only explicit seed hosts are actively checked unless --include-discovered is supplied.",
            "Only configured TCP ports are checked; UDP and origin-IP discovery are not implemented.",
            "Built-in HTTP checks use HEAD / without redirects, authentication, cookies, or response bodies.",
            "TLS certificates are collected only when normal trust and hostname verification succeeds.",
            "HTTP headers and unsolicited banners are unverified claims, not confirmed OS/software versions.",
            "No-response ports are not classified as closed; DNS timing is controlled by the OS resolver.",
            "Wildcard-only certificate entries are not treated as concrete live hosts.",
        ],
    }
