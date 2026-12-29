import ipaddress
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Callable

from .core import public_address


XML_LIMIT = 4 * 1024 * 1024
PORTS_PER_BATCH = 64


class NmapError(RuntimeError):
    pass


def find_nmap() -> str:
    executable = shutil.which("nmap")
    if not executable:
        raise FileNotFoundError(
            "Nmap is not installed. Install it separately: brew install nmap "
            "(macOS) or sudo apt install nmap (Debian/Ubuntu)"
        )
    return executable


def parse_xml(data: bytes, address: str, ports: list[int]) -> dict:
    if len(data) > XML_LIMIT:
        raise NmapError("Nmap XML exceeded 4 MiB; service identification is incomplete")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise NmapError(f"Invalid Nmap XML: {exc}") from exc
    finished = root.find("runstats/finished")
    if root.tag != "nmaprun" or root.get("scanner") != "nmap":
        raise NmapError("Unexpected Nmap XML document")
    if finished is None or finished.get("exit") != "success":
        raise NmapError("Nmap did not report a successful completion")
    hosts = root.findall("host")
    if len(hosts) != 1:
        raise NmapError("Nmap did not report exactly one scoped host; it may have timed out")
    addresses = [
        item.get("addr") for item in hosts[0].findall("address")
        if item.get("addrtype") in {"ipv4", "ipv6"}
    ]
    try:
        matches = len(addresses) == 1 and ipaddress.ip_address(addresses[0]) == ipaddress.ip_address(address)
    except ValueError as exc:
        raise NmapError("Nmap returned an invalid host address") from exc
    if not matches:
        raise NmapError("Nmap returned a host outside the requested scope")
    services = {}
    for node in hosts[0].findall("ports/port"):
        try:
            port = int(node.get("portid", ""))
        except ValueError as exc:
            raise NmapError("Nmap returned an invalid port") from exc
        if node.get("protocol") != "tcp" or port not in ports or port in services:
            raise NmapError("Nmap returned an unexpected or duplicate endpoint")
        state = node.find("state")
        if state is None or state.get("state") not in {
            "open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered",
        }:
            raise NmapError("Nmap omitted or returned an invalid endpoint state")
        service = node.find("service")
        services[port] = {
            "state": state.get("state"), "reason": state.get("reason"),
            "service": dict(service.attrib) if service is not None else {},
            "cpe": [item.text for item in node.findall("service/cpe") if item.text],
        }
    return {"scanner_version": root.get("version"), "services": services}


def inspect_services(executable: str, address: str, ports: list[int], timeout: float) -> dict:
    address = str(ipaddress.ip_address(address))
    if not public_address(address):
        raise ValueError("Nmap connections to non-public addresses are forbidden")
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise ValueError("Nmap requires explicit TCP ports between 1 and 65535")
    command = [
        executable, "--unprivileged", "-sT", "-sV", "--version-light",
        "-Pn", "-n", "--disable-arp-ping", "--max-retries", "1",
        "--max-parallelism", "4", "--host-timeout", f"{timeout:g}s",
        "-p", ",".join(str(port) for port in sorted(set(ports))), "-oX", "-",
    ]
    if ipaddress.ip_address(address).version == 6:
        command.append("-6")
    command.append(address)
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        completed = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
            timeout=timeout + 5, check=False,
        )
        errors.seek(0)
        diagnostic = errors.read(4097)
        if completed.returncode:
            message = diagnostic[:4096].decode("utf-8", errors="replace").strip()
            if len(diagnostic) > 4096:
                message += " [stderr truncated]"
            raise NmapError(f"Nmap exited with status {completed.returncode}: {message}")
        output.seek(0)
        result = parse_xml(output.read(XML_LIMIT + 1), address, ports)
    result["command"] = command
    result["diagnostic"] = diagnostic[:4096].decode("utf-8", errors="replace").strip()
    result["diagnostic_truncated"] = len(diagnostic) > 4096
    return result


def enrich_services(
    report: dict, executable: str, timeout: float,
    progress: Callable[[str], None] | None = None,
) -> None:
    scope = report["scope"]
    if not scope["active"]:
        raise ValueError("Nmap requires authorized active checks")
    targets = {}
    for asset in report["assets"]:
        if asset["host"] not in scope["seeds"] and not scope["include_discovered"]:
            continue
        for check in asset["checks"]:
            if (check["state"] == "open" and check["address"] in asset["addresses"]
                and check["port"] in scope["ports"]):
                targets.setdefault(check["address"], {}).setdefault(check["port"], []).append(check)
    scope["nmap_service_detection"] = True
    scope["nmap_host_timeout_seconds"] = timeout
    batches = []
    for address, endpoints in targets.items():
        ports = sorted(endpoints)
        for offset in range(0, len(ports), PORTS_PER_BATCH):
            batch_ports = ports[offset:offset + PORTS_PER_BATCH]
            if progress:
                progress(f"Nmap service identification: {address}, {len(batch_ports)} open TCP ports")
            batch = {
                "address": address, "ports": batch_ports,
                "started_at": datetime.now(timezone.utc).isoformat(),
            }
            try:
                result = inspect_services(executable, address, batch_ports, timeout)
                batch.update({key: value for key, value in result.items() if key != "services"})
                batch["status"] = "ok"
                for port in batch_ports:
                    evidence = result["services"].get(port)
                    if evidence is None:
                        evidence = {
                            "status": "not_reported",
                            "error": "Nmap omitted this port; identification is incomplete",
                        }
                        batch["status"] = "partial"
                        report["warnings"].append(f"Nmap {address}:{port}: {evidence['error']}")
                    else:
                        evidence = {"status": "ok", **evidence}
                    for check in endpoints[port]:
                        check["nmap"] = evidence.copy()
                        detected = evidence.get("service", {})
                        if evidence.get("state") != "open" or detected.get("method") != "probed":
                            continue
                        service = check.setdefault("service", {"protocol": None, "software": []})
                        if not service.get("protocol") and detected.get("name"):
                            service["protocol"] = (
                                f"{detected['tunnel']}/" if detected.get("tunnel") else ""
                            ) + detected["name"]
                        if detected.get("product"):
                            software = {
                                "product": detected["product"], "version": detected.get("version"),
                                "source": "Nmap service probe",
                                "confidence": "unverified_service_fingerprint",
                            }
                            if not any(
                                item["product"] == software["product"] and item["version"] == software["version"]
                                for item in service["software"]
                            ):
                                service["software"].append(software)
                if result["diagnostic"]:
                    batch["status"] = "partial"
                    report["warnings"].append(f"Nmap {address}: {result['diagnostic']}")
            except (OSError, ValueError, NmapError, subprocess.TimeoutExpired) as exc:
                batch.update({"status": "error", "error": str(exc)})
                report["warnings"].append(f"Nmap {address}: {exc}")
                for port in batch_ports:
                    for check in endpoints[port]:
                        check["nmap"] = {"status": "error", "error": str(exc)}
            batch["finished_at"] = datetime.now(timezone.utc).isoformat()
            batches.append(batch)
    status = "partial" if any(batch["status"] != "ok" for batch in batches) else "ok" if batches else "not_run"
    report["nmap"] = {"status": status, "batches": batches}
    report["sources"].append({"type": "nmap_service_detection", "status": status})
    report["limitations"].extend([
        "Nmap identification probes only TCP endpoints already observed open in the authorized active scope.",
        "Nmap uses numeric IPs without DNS resolution; it may see a default virtual host rather than the seed's application.",
        "Nmap fingerprints, CPEs and OS hints are unverified observations, not confirmed vulnerabilities or OS inventories.",
        "Version-light probes may send protocol requests and run Nmap's version-category scripts; no vulnerability scripts are selected.",
        "Each Nmap batch covers at most 64 ports with a host timeout and a process deadline five seconds later.",
        "Nmap's version-detection exclusions, including TCP 9100, remain enabled; some services may be unidentified.",
    ])
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
