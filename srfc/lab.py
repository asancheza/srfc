import argparse
import base64
import http.client
import json
import os
import re
import secrets
import stat
import hashlib
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from .report import save_reports
from .core import PinnedHTTPConnection, PinnedHTTPSConnection, resolve_host
from .web import BODY_LIMIT, LoginPage, _read_public_url, discover_site, normalize_url, origin, safe_url


ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
APP_IMAGE = "bkimminich/juice-shop:latest"
LAB_URL = "http://juice.lab:3000"
SCAN_URL = LAB_URL + "/rest/products/search?q=apple"
RULES = {"sqli": {"40018": "SQL injection"},
         "reflected-xss": {"40012": "Reflected XSS"}}
BROAD_RULES = {
    "0": "Directory browsing",
    "6": "Path traversal",
    "10045": "Source code disclosure",
    "20019": "External redirect",
    "40003": "CRLF injection",
    "40008": "Parameter tampering",
    "40009": "Server side include",
    "40012": "Reflected XSS",
    "40013": "Session fixation",
    "40014": "Persistent XSS",
    "40016": "Persistent XSS",
    "40017": "Persistent XSS",
    "40018": "SQL injection",
    "40019": "SQL injection - MySQL",
    "40020": "SQL injection - Hypersonic",
    "40021": "SQL injection - Oracle",
    "40022": "SQL injection - PostgreSQL",
    "40024": "SQL injection - SQLite",
    "40026": "DOM XSS",
    "40027": "SQL injection - Microsoft SQL Server",
    "40032": ".htaccess information leak",
    "40042": "Spring Actuator information leak",
    "90021": "XPath injection",
    "90023": "XML external entity",
    "90024": "Padding oracle",
    "90028": "Insecure HTTP method",
}
BROAD_CORE = {"6", "40012", "40018", "20019"}
FORBIDDEN_AUTH_PATH = re.compile(
    r"(?:^|/)(?:logout|signout|delete|remove|destroy|checkout|payment|purchase|"
    r"unsubscribe|reset|recover|forgot|register|signup)(?:/|$)", re.I,
)
SPEC_URLS = (
    LAB_URL + "/api-docs/swagger.json",
    LAB_URL + "/swagger.json",
    LAB_URL + "/openapi.json",
    LAB_URL + "/api/swagger.json",
    LAB_URL + "/swagger.yml",
    LAB_URL + "/swagger.yaml",
)
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .()/_,'\"::-]{0,90}")
REMEDIATIONS = {
    "6": (
        "Path traversal",
        "Resolve paths against a fixed base directory and reject traversal outside it; allowlist expected filenames.",
    ),
    "10020": (
        "Missing anti-clickjacking protection",
        "Set X-Frame-Options or CSP frame-ancestors to the smallest required allowlist.",
    ),
    "10021": (
        "Missing MIME sniffing protection",
        "Return X-Content-Type-Options: nosniff and an accurate Content-Type.",
    ),
    "10035": (
        "Missing transport security policy",
        "Serve HSTS over HTTPS with a suitable max-age; add includeSubDomains and preload only after validation.",
    ),
    "10036": (
        "Sensitive server information",
        "Remove unnecessary server and framework headers, but keep patch and version management as the primary control.",
    ),
    "10038": (
        "Missing content security policy",
        "Deploy a restrictive CSP; start in report-only mode, then use nonces/hashes and explicit script/style allowlists.",
    ),
    "10045": (
        "Source disclosure",
        "Block source maps, backups and source-control artifacts at the web tier and rotate any exposed credentials.",
    ),
    "10098": (
        "Cross-origin access policy",
        "Validate CORS against an exact origin allowlist, do not reflect arbitrary Origin values, and send Vary: Origin.",
    ),
    "20019": (
        "Unvalidated redirect",
        "Accept only fixed or allowlisted relative redirect destinations; reject protocol-relative and external targets.",
    ),
    "40003": (
        "CRLF injection",
        "Reject CR/LF in all header values and use framework APIs that encode header input safely.",
    ),
    "40009": (
        "Server-side include injection",
        "Do not pass request input to SSI/template directives; remove SSI execution where it is not required.",
    ),
    "40012": (
        "Reflected cross-site scripting",
        "Apply context-specific output encoding and avoid inserting request data into HTML, attribute or script contexts.",
    ),
    "40013": (
        "Session fixation",
        "Rotate the session identifier after login, privilege changes and authentication recovery.",
    ),
    "40014": (
        "Persistent cross-site scripting",
        "Sanitize stored HTML with an allowlist and use context-specific output encoding on every rendering path.",
    ),
    "40016": (
        "Persistent cross-site scripting",
        "Sanitize stored HTML with an allowlist and use context-specific output encoding on every rendering path.",
    ),
    "40017": (
        "Persistent cross-site scripting",
        "Sanitize stored HTML with an allowlist and use context-specific output encoding on every rendering path.",
    ),
    "40018": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and reject unexpected input shapes.",
    ),
    "40019": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and use a least-privilege database account.",
    ),
    "40020": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and avoid exposing database error differences.",
    ),
    "40021": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and avoid database-specific string concatenation.",
    ),
    "40022": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and validate typed query parameters.",
    ),
    "40024": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and avoid dynamic SQL fragments.",
    ),
    "40026": (
        "DOM cross-site scripting",
        "Use safe DOM APIs, avoid innerHTML/document.write for untrusted values, and validate URLs before navigation.",
    ),
    "40027": (
        "SQL injection",
        "Replace string-built queries with parameterized statements and use a least-privilege database account.",
    ),
    "40032": (
        "Server configuration disclosure",
        "Deny access to dotfiles and server configuration files at both proxy and application layers.",
    ),
    "40042": (
        "Actuator information exposure",
        "Restrict management endpoints to an authenticated administrative network and disable unnecessary endpoints.",
    ),
    "90021": (
        "XPath injection",
        "Use safe XPath variable binding or avoid XPath construction from request input.",
    ),
    "90022": (
        "Application error disclosure",
        "Return generic client errors and keep stack traces, paths and framework details only in protected logs.",
    ),
    "90023": (
        "XML external entity processing",
        "Disable DTD and external entity resolution; use a hardened XML parser or migrate to a safer format.",
    ),
    "90024": (
        "Padding oracle",
        "Use authenticated encryption, uniform error responses and avoid exposing decrypt/validation distinctions.",
    ),
    "90028": (
        "Insecure HTTP method",
        "Allow only required methods at the route and proxy layers; return 405 for other methods.",
    ),
}


EXEC_HTTP = r"""
import base64, json, sys, http.client
req = json.loads(sys.stdin.read())
conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=req["timeout"])
try:
    conn.request(req["method"], req["path"], body=base64.b64decode(req["body"]), headers=req["headers"])
    resp = conn.getresponse()
    data = resp.read(req["limit"] + 1)
    if len(data) > req["limit"]:
        sys.exit(3)
    json.dump({"status": resp.status, "type": resp.getheader("Content-Type", ""),
               "body": base64.b64encode(data).decode()}, sys.stdout)
finally:
    conn.close()
"""


def docker(*args, environment=None):
    try:
        return subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=45, check=True,
            env=environment,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Docker operation failed ({args[0]}); check Docker and locally installed images") from exc


def assert_unpublishable(container):
    config = json.loads(docker("inspect", container))[0]
    if config["HostConfig"].get("PortBindings") or any((config["NetworkSettings"].get("Ports") or {}).values()):
        raise RuntimeError("Lab container published a host port")
    if config["HostConfig"].get("Privileged") or config["HostConfig"].get("NetworkMode") == "host":
        raise RuntimeError("Lab container has a forbidden network or privilege mode")


def exec_http(container, method, path, headers=None, body=b"", timeout=20, limit=4 * 1024 * 1024):
    payload = json.dumps({
        "method": method, "path": path, "headers": headers or {},
        "body": base64.b64encode(body).decode(), "timeout": timeout, "limit": limit,
    })
    try:
        completed = subprocess.run(
            ["docker", "exec", "-i", container, "python3", "-c", EXEC_HTTP],
            input=payload, capture_output=True, text=True, timeout=timeout + 5, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Container HTTP call exceeded its deadline") from exc
    if completed.returncode or not completed.stdout:
        raise RuntimeError("Container HTTP call failed")
    result = json.loads(completed.stdout)
    content_type = result["type"].split(";")[0].strip().lower()
    if not re.fullmatch(r"[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}", content_type):
        content_type = "application/octet-stream"
    return result["status"], base64.b64decode(result["body"]), content_type


def api(container, key, component, kind, operation, **params):
    status, body, _ = exec_http(
        container, "POST", f"/JSON/{component}/{kind}/{operation}/",
        headers={"X-ZAP-API-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
        body=urllib.parse.urlencode(params).encode(), timeout=30,
    )
    if status != 200:
        raise RuntimeError(f"Scanner API failed: {component}/{operation} (HTTP {status})")
    result = json.loads(body)
    if {"code", "message"} <= result.keys() and "Result" not in result:
        code = str(result["code"])
        code = code if re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", code) else "unknown"
        raise RuntimeError(f"Scanner API failed: {component}/{operation} ({code})")
    return result


def guard_status(container, key):
    status, body, _ = exec_http(
        container, "GET", "/__srfc_guard__/status", headers={"X-Srfc-Key": key}, timeout=5, limit=4096,
    )
    if status != 200:
        raise RuntimeError("Guard status rejected the control key")
    return json.loads(body)


def guard_control(container, key, operation):
    status, body, _ = exec_http(
        container, "POST", f"/__srfc_guard__/{operation}", headers={"X-Srfc-Key": key}, timeout=5, limit=4096,
    )
    if status != 200:
        raise RuntimeError("Guard control rejected the control key")
    return json.loads(body)


def fetch_guard(container, url, timeout):
    status, body, content_type = exec_http(container, "GET", url, timeout=timeout, limit=BODY_LIMIT)
    return body, {"status": status, "content_type": content_type, "bytes": len(body)}


def target_origin(url):
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def scope_regex(url):
    return re.escape(target_origin(url)) + r".*"


def configure_zap(container, key, rules, broad, seconds, target=LAB_URL, guarded=True):
    def action(component, operation, **params):
        return api(container, key, component, "action", operation, **params)

    if guarded:
        action("network", "setHttpProxy", host="srfc.guard", port=8080)
        exclusions = api(container, key, "network", "view", "getHttpProxyExclusions").get("getHttpProxyExclusions") or []
        if isinstance(exclusions, dict):
            exclusions = [exclusions]
        for exclusion in exclusions:
            host = exclusion.get("host") if isinstance(exclusion, dict) else None
            if host:
                action("network", "removeHttpProxyExclusion", host=host)
        action("network", "setHttpProxyEnabled", enabled="true")
    else:
        action("network", "setHttpProxyEnabled", enabled="false")
    action("network", "setSocksProxyEnabled", enabled="false")
    action("network", "setConnectionTimeout", timeout=8 if broad else 3)
    proxy_enabled = api(container, key, "network", "view", "isHttpProxyEnabled")["isHttpProxyEnabled"] == "true"
    if proxy_enabled != guarded:
        raise RuntimeError("ZAP did not enable the mandatory egress guard")
    if not broad:
        action("pscan", "disableAllScanners")
    context = action("context", "newContext", contextName="srfc-lab")["contextId"]
    action(
        "context", "includeInContext", contextName="srfc-lab",
        regex=scope_regex(target) if broad else re.escape(target) + r"(?:\?[^#]*)?",
    )
    try:
        action(
            "context", "excludeFromContext", contextName="srfc-lab",
            regex=r"(?i)" + re.escape(target_origin(target))
            + r"(?:logout|signout|delete|remove|destroy|checkout|payment|purchase|unsubscribe|"
            r"reset|recover|forgot|register|signup)(?:[/?#]|$)",
        )
    except RuntimeError:
        pass
    action("context", "setContextInScope", contextName="srfc-lab", booleanInScope="true")
    action(
        "ascan", "addScanPolicy", scanPolicyName="srfc-lab",
        attackStrength="MEDIUM" if broad else "LOW", alertThreshold="LOW" if broad else "MEDIUM",
    )
    action("ascan", "disableAllScanners", scanPolicyName="srfc-lab")
    catalog = {
        str(item["id"]) for item in api(container, key, "ascan", "view", "scanners", scanPolicyName="srfc-lab")["scanners"]
    }
    selected = [rule_id for rule_id in rules if rule_id in catalog]
    if broad and not BROAD_CORE <= set(selected):
        raise RuntimeError("The engine is missing required in-band detection rules")
    if not broad and set(selected) != set(rules):
        raise RuntimeError("The engine did not enable exactly the requested SQLi/XSS rules")
    if selected:
        action("ascan", "enableScanners", ids=",".join(selected), scanPolicyName="srfc-lab")
    minutes = max(1, min(12, seconds // 60))
    for operation, params in [
        ("setOptionThreadPerHost", {"Integer": 1}),
        ("setOptionTargetParamsInjectable", {"Integer": 19 if broad else 1}),
        ("setOptionTargetParamsEnabledRPC", {"Integer": 0}),
        ("setOptionHandleAntiCSRFTokens", {"Boolean": "true" if broad else "false"}),
        ("setOptionMaxScanDurationInMins", {"Integer": minutes}),
        ("setOptionMaxRuleDurationInMins", {"Integer": 1 if broad else 2}),
    ]:
        action("ascan", operation, **params)
    scanners = api(container, key, "ascan", "view", "scanners", scanPolicyName="srfc-lab")["scanners"]
    enabled = {str(item["id"]) for item in scanners if str(item.get("enabled")).lower() == "true"}
    if enabled != set(selected):
        raise RuntimeError("The engine did not enable the selected in-band rules")
    passive = False
    if broad:
        try:
            action("pscan", "enableAllScanners")
            action("pscan", "setEnabled", enabled="true")
            passive = True
        except RuntimeError:
            passive = False
    return context, {rule_id: rules[rule_id] for rule_id in selected}, passive


def sanitized_alert(
    alert, rules, response=None, allow_other=False, allowed_host="juice.lab",
    fallback_url=None, allowed_origin=None,
):
    identifier = str(alert.get("pluginId"))
    if not re.fullmatch(r"\d{1,6}", identifier) or (identifier not in rules and not allow_other):
        return None
    name = rules.get(identifier)
    if not name:
        raw = str(alert.get("alert") or alert.get("name") or "")
        name = raw if SAFE_NAME.fullmatch(raw) else "Scanner alert"
    confidence = alert.get("confidence", "Unknown")
    if confidence == "Confirmed":
        confidence = "High (engine assertion; unverified)"
    if confidence not in {"False Positive", "Low", "Medium", "High", "High (engine assertion; unverified)"}:
        confidence = "Unknown"
    risk = alert.get("risk", "Unknown")
    method = str(alert.get("method") or "GET").upper()
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        method = "GET"
    try:
        url = safe_url(alert.get("url") or fallback_url or LAB_URL + "/")
    except ValueError:
        url = fallback_url or LAB_URL + "/"
    if urllib.parse.urlsplit(url).hostname != allowed_host:
        return None
    if allowed_origin and origin(url) != allowed_origin:
        return None
    parameter = str(alert.get("param") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:$ -]{1,64}", parameter):
        parameter = ""
    remediation = REMEDIATIONS.get(identifier)
    description = remediation[0] if remediation else "Review and independently validate this scanner observation."
    suggestion = remediation[1] if remediation else (
        "Reproduce the issue manually, map it to the affected component, and apply the minimum safe code or configuration fix."
    )
    cwe = str(alert.get("cweid") or "").strip()
    wasc = str(alert.get("wascid") or "").strip()
    return {
        "rule_id": identifier, "name": name, "classification": "unverified_scanner_alert",
        "risk": risk if risk in {"Informational", "Low", "Medium", "High"} else "Unknown",
        "confidence": confidence,
        "request": {"method": method, "url": url},
        "response": response,
        "parameter": parameter,
        "occurrences": 1,
        "affected_urls": [url],
        "category": description,
        "cwe_id": int(cwe) if re.fullmatch(r"\d{1,5}", cwe) else None,
        "wasc_id": int(wasc) if re.fullmatch(r"\d{1,3}", wasc) else None,
        "remediation": suggestion,
        "autoremediation": {
            "enabled": False,
            "reason": "No application source, deployment access, or stack-specific change was authorized.",
        },
        "evidence_note": "Query values, headers, cookies, credentials, payloads and bodies intentionally omitted.",
    }


def collect_alerts(container, key, rules, allow_other=False, target=LAB_URL):
    allowed_host = urllib.parse.urlsplit(target).hostname
    alerts = []
    for start in range(0, 1000, 200):
        page = api(container, key, "core", "view", "alerts", baseurl=target, start=start, count=200)["alerts"]
        alerts.extend(page)
        if len(page) < 200:
            break
    result = []
    for alert in alerts:
        response = None
        if alert.get("messageId") and not allow_other:
            try:
                message = api(container, key, "core", "view", "message", id=alert["messageId"])["message"]
                status = re.match(r"HTTP/\S+\s+(\d{3})", message.get("responseHeader", ""))
                response = {"status": int(status[1]) if status else None,
                            "body_bytes_utf8": len(message.get("responseBody", "").encode())}
            except (RuntimeError, KeyError, ValueError):
                response = None
        try:
            result.append(sanitized_alert(
                alert, rules, response, allow_other, allowed_host, target, origin(target)
            ))
        except ValueError:
            result.append(sanitized_alert(
                {**alert, "url": target}, rules, response, allow_other, allowed_host, target, origin(target)
            ))
    grouped = {}
    order = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3, "Unknown": 4}
    for item in (item for item in result if item):
        active = item["rule_id"] in rules
        identity = (
            item["rule_id"],
            item.get("parameter", ""),
            item["request"]["method"] if active else "",
            item["request"]["url"] if active else "",
        )
        if identity not in grouped:
            grouped[identity] = item
        else:
            grouped[identity]["occurrences"] += 1
            url = item["request"]["url"]
            if len(grouped[identity]["affected_urls"]) < 20 and url not in grouped[identity]["affected_urls"]:
                grouped[identity]["affected_urls"].append(url)
    unique = sorted(
        grouped.values(),
        key=lambda item: (
            0 if item["rule_id"] in rules else 1,
            order.get(item["risk"], 5),
            item["rule_id"],
        ),
    )
    return unique[:80], max(0, len(unique) - 80)


def zap_message_count(container, key, target):
    result = api(container, key, "core", "view", "numberOfMessages", baseurl=target)
    return int(result.get("numberOfMessages", 0))


def discover(container, key, context, max_requests, deadline, warnings, room=None, target=LAB_URL):
    coverage = {"spider": "not_started", "ajax_spider": "not_started", "openapi": "not_found", "urls": 0}

    if room is None:
        room = lambda: time.monotonic() < deadline

    if room():
        try:
            for operation, params in (
                ("setOptionMaxDuration", {"Integer": 1}),
                ("setOptionThreadCount", {"Integer": 1}),
                ("setOptionMaxDepth", {"Integer": 5}),
                ("setOptionProcessForm", {"Boolean": "true"}),
            ):
                try:
                    api(container, key, "spider", "action", operation, **params)
                except RuntimeError:
                    continue
            scan_id = api(
                container, key, "spider", "action", "scan", url=target,
                contextName="srfc-lab", subtreeOnly="true",
            )["scan"]
            while room():
                if int(api(container, key, "spider", "view", "status", scanId=scan_id)["status"]) >= 100:
                    coverage["spider"] = "completed"
                    break
                time.sleep(2)
            else:
                coverage["spider"] = "budget"
                try:
                    api(container, key, "spider", "action", "stop", scanId=scan_id)
                except RuntimeError:
                    pass
            if coverage["spider"] == "not_started":
                coverage["spider"] = "completed"
            urls = api(container, key, "spider", "view", "allUrls").get("allUrls") or []
            coverage["urls"] = len(urls) if isinstance(urls, list) else 0
        except (RuntimeError, KeyError, TypeError, ValueError):
            coverage["spider"] = "unavailable"
            warnings.append("Traditional spider did not run; active coverage uses the seeded site tree")
    else:
        coverage["spider"] = "skipped"
    specs = SPEC_URLS if target == LAB_URL else tuple(
        urllib.parse.urljoin(target_origin(target), path)
        for path in ("api-docs/swagger.json", "swagger.json", "openapi.json", "api/swagger.json", "swagger.yml", "swagger.yaml")
    )
    for spec in specs:
        if not room():
            break
        try:
            api(container, key, "openapi", "action", "importUrl", url=spec, contextId=context)
            coverage["openapi"] = "imported"
            break
        except RuntimeError:
            continue
    if room():
        try:
            try:
                api(container, key, "ajaxSpider", "action", "setOptionMaxDuration", Integer=1)
            except RuntimeError:
                pass
            api(
                container, key, "ajaxSpider", "action", "scan", url=target,
                contextName="srfc-lab", inScope="true", subtreeOnly="true",
            )
            while room():
                if api(container, key, "ajaxSpider", "view", "status")["status"] != "running":
                    coverage["ajax_spider"] = "completed"
                    break
                time.sleep(2)
            else:
                coverage["ajax_spider"] = "budget"
                try:
                    api(container, key, "ajaxSpider", "action", "stop")
                except RuntimeError:
                    pass
            if coverage["ajax_spider"] == "not_started":
                coverage["ajax_spider"] = "completed"
        except (RuntimeError, KeyError, TypeError):
            coverage["ajax_spider"] = "unavailable"
            warnings.append("Browser spider did not run; client-rendered routes may be missed")
    else:
        coverage["ajax_spider"] = "skipped"
    return coverage


def run_lab(profile, max_requests, seconds, report):
    prefix = "srfc-" + secrets.token_hex(5)
    networks, containers = [], []
    key, guard_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    broad = profile == "broad"
    environment = {**os.environ, "SRFC_GUARD_KEY": guard_key,
                   "SRFC_MAX_REQUESTS": str(max_requests), "SRFC_SECONDS": str(seconds),
                   "SRFC_GUARD_MODE": "broad" if broad else "narrow",
                   "SRFC_MIN_INTERVAL": "0.2" if broad else "0.5"}
    rules = BROAD_RULES if broad else {
        rule_id: title for name, entries in RULES.items()
        if profile in {name, "sqli-xss"} for rule_id, title in entries.items()
    }
    dast = report["dast"]
    try:
        images = {}
        for image in [ZAP_IMAGE, APP_IMAGE]:
            inspected = json.loads(docker("image", "inspect", image))[0]
            images[image] = {"id": inspected["Id"], "digests": inspected.get("RepoDigests", [])}
        dast["images"] = images
        for suffix in ["app", "scan"]:
            name = prefix + "-" + suffix
            docker("network", "create", "--internal", "--label", f"srfc.lab={prefix}", name)
            networks.append(name)
            if not json.loads(docker("network", "inspect", name))[0]["Internal"]:
                raise RuntimeError("Docker did not create an isolated internal network")

        def start(suffix, image, *arguments, extra=(), memory="512m", pids=256):
            name = prefix + "-" + suffix
            containers.append(name)
            docker("run", "-d", "--name", name, "--label", f"srfc.lab={prefix}",
                   "--cap-drop=ALL", "--security-opt=no-new-privileges", f"--pids-limit={pids}",
                   f"--memory={memory}", "--cpus=1", *extra, image, *arguments, environment=environment)
            return name

        start("app", APP_IMAGE, extra=("--network", networks[0], "--network-alias", "juice.lab"))
        guard = start(
            "guard", ZAP_IMAGE, "python3", "/lab_guard.py",
            extra=("--network", networks[0],
                   "-e", "SRFC_GUARD_KEY", "-e", "SRFC_MAX_REQUESTS", "-e", "SRFC_SECONDS",
                   "-e", "SRFC_GUARD_MODE", "-e", "SRFC_MIN_INTERVAL",
                   "--mount", f"type=bind,src={Path(__file__).with_name('lab_guard.py').resolve()},dst=/lab_guard.py,readonly"),
        )
        docker("network", "connect", "--alias", "srfc.guard", networks[1], guard)
        zap = start(
            "zap", ZAP_IMAGE, "/zap/zap.sh", "-daemon", "-host", "127.0.0.1", "-port", "8080",
            "-config", f"api.key={key}", "-config", "api.addrs.addr.name=127.0.0.1",
            "-config", "api.addrs.addr.regex=false", "-config", "start.checkForUpdates=false",
            "-config", "start.checkAddonUpdates=false",
            extra=("--network", networks[1]), memory="3g" if broad else "2g", pids=2048 if broad else 1024,
        )
        for name in (guard, zap):
            assert_unpublishable(name)
        ready_deadline = time.monotonic() + 150
        while True:
            try:
                version = api(zap, key, "core", "view", "version")["version"]
                _, metadata = fetch_guard(guard, SCAN_URL, 3)
                if metadata["status"] == 200:
                    break
            except (OSError, ValueError, RuntimeError):
                pass
            if time.monotonic() >= ready_deadline:
                states = []
                for name in containers:
                    try:
                        running = json.loads(docker("inspect", name))[0]["State"].get("Running")
                    except (RuntimeError, KeyError, IndexError):
                        running = False
                    states.append(f"{name.rsplit('-', 1)[-1]}={'up' if running else 'down'}")
                raise RuntimeError("The isolated lab did not become ready within 150 seconds (" + ", ".join(states) + ")")
            time.sleep(2)
        context, rules, passive = configure_zap(zap, key, rules, broad, seconds)
        dast["engine"] = {"name": "OWASP ZAP", "version": version, "rules": rules, "passive": passive}
        if broad and not passive:
            report["warnings"].append("Passive scanners were not enabled; header and cookie checks may be missing")
        started = time.monotonic()
        guard_control(guard, guard_key, "arm")
        page_body, page = fetch_guard(guard, LAB_URL + "/", 5)
        logins = []
        if page["status"] == 200 and page["content_type"] in {"text/html", "application/xhtml+xml"}:
            parser = LoginPage()
            parser.feed(page_body.decode("utf-8", errors="replace"))
            for form in parser.forms:
                if "password" in form["input_types"]:
                    logins.append({"url": safe_url(LAB_URL + "/"), "method": form["method"], "action": "",
                                   "submitted": False, "input_types": form["input_types"]})
        report["web"] = {"sites": [{
            "seed": safe_url(LAB_URL + "/"), "pages": [{"url": safe_url(LAB_URL + "/"), **page}],
            "logins": logins, "external_auth": [], "errors": [], "requests": 1, "limited": not broad,
            "note": (
                "Same-origin lab crawl. Client-only routes can still be missed. Payloads are not stored."
                if broad else
                "Static homepage only. SPA links and login forms are not executed or crawled."
            ),
        }], "javascript": broad, "requests": 1}
        request = "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: juice.lab:3000\r\nConnection: close\r\n\r\n"
        before = guard_status(guard, guard_key)["requests"]
        api(zap, key, "core", "action", "sendRequest", request=request, followRedirects="false")
        if guard_status(guard, guard_key)["requests"] <= before:
            raise RuntimeError("ZAP seed request did not traverse the mandatory guard")
        if broad:
            def lab_room():
                status = guard_status(guard, guard_key)
                return status["requests"] < int(max_requests * 0.35) and time.monotonic() < started + seconds - 90

            dast["coverage"] = discover(
                zap, key, context, max_requests, started + seconds, report["warnings"], room=lab_room,
            )
        scan_targets = [SCAN_URL] + ([LAB_URL] if broad else [])
        scan_id = None
        dast["status"] = "partial"
        for index, target in enumerate(scan_targets):
            if guard_status(guard, guard_key)["requests"] >= max_requests or time.monotonic() - started >= seconds:
                dast["stop_reason"] = "request_or_time_budget"
                break
            scan_id = api(
                zap, key, "ascan", "action", "scan", url=target,
                recurse="true" if target == LAB_URL else "false", inScopeOnly="true",
                scanPolicyName="srfc-lab", method="GET", contextId=context,
            )["scan"]
            reserve = int(max_requests * (0.65 if index == 0 and broad else 1))
            finished = False
            while time.monotonic() - started < seconds:
                status = guard_status(guard, guard_key)
                if status["requests"] >= max_requests or status["expired"] or status["requests"] >= reserve:
                    if status["requests"] >= max_requests or status["expired"]:
                        dast["stop_reason"] = "request_or_time_budget"
                    break
                progress = api(zap, key, "ascan", "view", "status", scanId=scan_id)["status"]
                if int(progress) == 100:
                    finished = True
                    if index == len(scan_targets) - 1:
                        dast["status"] = "completed"
                    break
                time.sleep(2)
            else:
                dast["stop_reason"] = "wall_clock_budget"
            if not finished:
                try:
                    api(zap, key, "ascan", "action", "stop", scanId=scan_id)
                except RuntimeError:
                    report["warnings"].append("Could not confirm the scanner stop; the guard budget is already closed")
            if dast.get("stop_reason"):
                break
        guard_control(guard, guard_key, "stop")
        dast["guard"] = {k: v for k, v in guard_status(guard, guard_key).items() if k in {"requests", "blocked", "expired"}}
        dast["alerts"], omitted = collect_alerts(zap, key, rules, allow_other=broad)
        if omitted:
            dast["alerts_omitted"] = omitted
            report["warnings"].append(f"{omitted} additional scanner alerts omitted after deduplication")
        dast["seconds"] = round(time.monotonic() - started, 2)
        if dast["status"] != "completed":
            report["warnings"].append("DAST stopped at its budget; coverage is incomplete")
    finally:
        cleanup_errors = []
        for name in reversed(containers):
            try:
                docker("rm", "-f", name)
            except RuntimeError:
                cleanup_errors.append(name)
        for name in reversed(networks):
            try:
                docker("network", "rm", name)
            except RuntimeError:
                cleanup_errors.append(name)
        dast["cleanup"] = "failed" if cleanup_errors else "completed"
        if cleanup_errors:
            report["warnings"].append("Could not remove these exact lab resources: " + ", ".join(cleanup_errors))


def external_target(value):
    target = normalize_url(value)
    parts = urllib.parse.urlsplit(target)
    if parts.fragment:
        raise ValueError("DAST target must not contain a fragment")
    asset = resolve_host(parts.hostname, ["dast_preflight"])
    if asset["dns_error"]:
        raise ValueError("DAST target could not be resolved")
    if not asset["addresses"] or asset["excluded_addresses"]:
        raise ValueError("DAST target must resolve only to globally routable addresses")
    return target


def load_auth_profile(path, target):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Authentication profile must be a regular, non-symlink file")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ValueError("Authentication profile permissions must be 0600 or stricter")
    raw = path.read_bytes()
    if len(raw) > 16384:
        raise ValueError("Authentication profile exceeds 16 KiB")
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Authentication profile is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("Authentication profile must be a JSON object")
    if data.get("environment") != "test":
        raise ValueError("Authentication profile must declare environment: test")
    headers = data.get("headers")
    if not isinstance(headers, dict) or not 1 <= len(headers) <= 8:
        raise ValueError("Authentication profile needs 1-8 request headers")
    allowed = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token", "x-requested-with"}
    cleaned = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("Authentication header names and values must be strings")
        canonical = "-".join(part.capitalize() for part in name.strip().split("-"))
        lowered = canonical.lower()
        if lowered not in allowed and not lowered.startswith("x-srfc-auth-"):
            raise ValueError(f"Authentication header is not allowed: {canonical}")
        if (
            not value.strip()
            or len(value) > 8192
            or "\r" in value
            or "\n" in value
            or canonical.lower() in {"host", "content-length", "transfer-encoding"}
        ):
            raise ValueError(f"Invalid authentication header value: {canonical}")
        cleaned[canonical] = value
    validation = data.get("validation")
    if not isinstance(validation, dict):
        raise ValueError("Authentication profile requires a validation object")
    validation_url = normalize_url(validation.get("url", ""))
    if origin(validation_url) != origin(target):
        raise ValueError("Authentication validation URL must use the exact target origin")
    expected = validation.get("status")
    if not isinstance(expected, int) or not 200 <= expected <= 399:
        raise ValueError("Authentication validation status must be 200-399")
    body_contains = validation.get("body_contains")
    body_not_contains = validation.get("body_not_contains")
    if not any(isinstance(item, str) and 0 < len(item) <= 256 for item in (body_contains, body_not_contains)):
        raise ValueError("Authentication validation requires body_contains or body_not_contains")
    name = data.get("name", "test account")
    if not isinstance(name, str) or len(name) > 80:
        raise ValueError("Authentication profile name is invalid")
    verification = data.get("verification", {})
    if verification and not isinstance(verification, dict):
        raise ValueError("Authentication verification settings must be an object")
    for key in ("authenticated_path", "mfa_path", "recovery_path"):
        if verification.get(key):
            verify_exact_path(target, verification[key])
    return {
        "name": name,
        "headers": cleaned,
        "verification": verification,
        "validation": {
            "url": validation_url, "status": expected,
            "body_contains": body_contains if isinstance(body_contains, str) else "",
            "body_not_contains": body_not_contains if isinstance(body_not_contains, str) else "",
        },
    }


def validate_auth_profile(profile, addresses):
    parts = urllib.parse.urlsplit(profile["validation"]["url"])
    port = parts.port or (443 if parts.scheme == "https" else 80)
    connection_type = PinnedHTTPSConnection if parts.scheme == "https" else PinnedHTTPConnection
    errors = []
    for address in addresses:
        connection = connection_type(parts.hostname, address, port, 10)
        try:
            headers = {
                **profile["headers"], "Accept-Encoding": "identity",
                "User-Agent": "srfc/auth-validation",
            }
            path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            body = response.read(64 * 1024 + 1)
            if len(body) > 64 * 1024:
                errors.append("response too large")
                continue
            expected = profile["validation"]
            text = body.decode("utf-8", errors="replace")
            if response.status != expected["status"]:
                errors.append(f"unexpected status {response.status}")
                continue
            if expected["body_contains"] and expected["body_contains"] not in text:
                errors.append("expected authenticated marker not found")
                continue
            if expected["body_not_contains"] and expected["body_not_contains"] in text:
                errors.append("unauthenticated marker is present")
                continue
            location = response.getheader("Location", "")
            if 300 <= response.status < 400 and "login" in location.lower():
                errors.append("redirected to login")
                continue
            return True
        except (OSError, ValueError) as exc:
            errors.append(type(exc).__name__)
        finally:
            connection.close()
    raise RuntimeError("Authenticated session validation failed: " + ", ".join(errors[:3]))


def verify_cookie_attributes(value):
    pieces = [part.strip() for part in value.split(";") if part.strip()]
    if not pieces or "=" not in pieces[0]:
        return None
    name, _ = pieces[0].split("=", 1)
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", name):
        return None
    attrs = {}
    for piece in pieces[1:]:
        key, separator, item = piece.partition("=")
        attrs[key.lower()] = item if separator else True
    expires = attrs.get("expires")
    max_age = attrs.get("max-age")
    deleted = (max_age == "0") or (isinstance(expires, str) and expires.lower().startswith("thu, 01 jan 1970"))
    return {
        "name": name,
        "secure": "secure" in attrs,
        "http_only": "httponly" in attrs,
        "same_site": str(attrs.get("samesite", "")).title() or "None stated",
        "path": str(attrs.get("path", "/"))[:256],
        "domain": str(attrs.get("domain", ""))[:256],
        "deleted": deleted,
    }


def verify_exact_path(target, raw_path):
    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        raise ValueError("Verification paths must be absolute paths beginning with /")
    parts = urllib.parse.urlsplit(raw_path)
    if parts.scheme or parts.netloc or parts.query or parts.fragment or "//" in raw_path:
        raise ValueError("Verification paths cannot contain origin, query, fragment, or repeated slash")
    path = normalize_url(urllib.parse.urljoin(target, raw_path))
    if origin(path) != origin(target):
        raise ValueError("Verification path must use the exact target origin")
    if FORBIDDEN_AUTH_PATH.search(parts.path):
        raise ValueError("Verification refuses state-changing or sensitive routes")
    return path


def verify_get(url, addresses, auth_headers=None):
    parts = urllib.parse.urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    connection_type = PinnedHTTPSConnection if parts.scheme == "https" else PinnedHTTPConnection
    errors = []
    for address in addresses:
        connection = connection_type(parts.hostname, address, port, 5)
        try:
            headers = {
                **(auth_headers or {}), "Accept": "text/html,application/json;q=0.9,*/*;q=0.1",
                "Accept-Encoding": "identity", "User-Agent": "srfc/verify",
            }
            connection.request(
                "GET", urllib.parse.urlunsplit(("", "", parts.path or "/", "", "")), headers=headers
            )
            response = connection.getresponse()
            body = response.read(64 * 1024 + 1)
            truncated = len(body) > 64 * 1024
            body = body[:64 * 1024]
            response_headers = response.getheaders()
            location = response.getheader("Location")
            return {
                "status": response.status,
                "content_type": response.getheader("Content-Type", "").split(";", 1)[0].lower(),
                "location": safe_url(urllib.parse.urljoin(url, location)) if location else None,
                "headers": response_headers,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_truncated": truncated,
                "body": body,
            }
        except (OSError, ValueError) as exc:
            errors.append(type(exc).__name__)
        finally:
            connection.close()
    raise RuntimeError("Verification GET failed: " + ", ".join(errors))


def verify_target(target, addresses, paths, auth=None):
    observations = []
    auth_headers = auth["headers"] if auth else None
    for raw_path in paths:
        url = verify_exact_path(target, raw_path)
        samples = []
        for attempt in range(2):
            if attempt:
                time.sleep(1)
            sample = verify_get(url, addresses, auth_headers)
            response_headers = sample.pop("headers")
            body = sample.pop("body")
            values = {}
            cookies = []
            for name, value in response_headers:
                lowered = name.lower()
                if lowered in {"content-security-policy", "content-security-policy-report-only"}:
                    values.setdefault(lowered, []).append(value)
                if lowered == "set-cookie":
                    parsed = verify_cookie_attributes(value)
                    if parsed:
                        cookies.append(parsed)
            sample["csp_enforced"] = bool(values.get("content-security-policy"))
            sample["csp_report_only"] = bool(values.get("content-security-policy-report-only"))
            sample["meta_csp"] = bool(
                re.search(
                    rb"""<meta\b[^>]+http-equiv=["']Content-Security-Policy["']""",
                    body, re.I,
                )
            )
            sample["cookies"] = cookies
            sample["redirected"] = 300 <= sample["status"] < 400
            samples.append(sample)
        html_samples = [
            sample for sample in samples
            if 200 <= sample["status"] < 300 and sample["content_type"] in {"text/html", "application/xhtml+xml"}
        ]
        missing_csp = len(html_samples) == 2 and not any(
            sample["csp_enforced"] or sample["meta_csp"] for sample in html_samples
        )
        cookie_findings = {}
        for sample in samples:
            for cookie in sample["cookies"]:
                if cookie["deleted"]:
                    continue
                existing = cookie_findings.setdefault(cookie["name"], {
                    **cookie, "samples": 0,
                })
                existing["samples"] += 1
        insecure_cookies = [
            cookie for cookie in cookie_findings.values()
            if cookie["samples"] == 2 and not cookie["secure"]
        ]
        observations.append({
            "url": safe_url(url),
            "samples": samples,
            "classification": {
                "csp_missing": missing_csp,
                "report_only_without_enforcement": (
                    len(html_samples) == 2
                    and all(not sample["csp_enforced"] and sample["csp_report_only"] for sample in html_samples)
                    and not any(sample["meta_csp"] for sample in html_samples)
                ),
                "cookies_without_secure": insecure_cookies,
                "stable": all(sample["status"] == samples[0]["status"] for sample in samples),
            },
        })
    return observations


def verify_auth_surfaces(target, addresses, auth, object_paths=None, second_auth=None):
    observations = []
    profile = auth["verification"] if isinstance(auth.get("verification"), dict) else {}

    for label, path in (
        ("authenticated", profile.get("authenticated_path")),
        ("mfa", profile.get("mfa_path")),
        ("recovery", profile.get("recovery_path")),
    ):
        if not path:
            continue
        url = verify_exact_path(target, path)
        anonymous = verify_get(url, addresses)
        authenticated = verify_get(url, addresses, auth["headers"])
        observation = {
            "kind": label, "url": safe_url(url),
            "anonymous_status": anonymous["status"],
            "authenticated_status": authenticated["status"],
            "anonymous_content_type": anonymous["content_type"],
            "authenticated_content_type": authenticated["content_type"],
            "authenticated_redirect": 300 <= authenticated["status"] < 400,
            "difference": (
                anonymous["status"] != authenticated["status"]
                or anonymous["body_sha256"] != authenticated["body_sha256"]
            ),
        }
        if label == "authenticated":
            observation["session_cookie_names"] = sorted({
                item["name"] for item in (
                    verify_cookie_attributes(value)
                    for header_name, value in authenticated["headers"]
                    if header_name.lower() == "set-cookie"
                ) if item
            })
        if label in {"mfa", "recovery"}:
            body = authenticated["body"][:64 * 1024].decode("utf-8", errors="replace")
            observation["forms_observed"] = [
                form for form in form_summary(body)
                if form["action"] != "/template/login"
            ]
        anonymous.pop("body", None)
        authenticated.pop("body", None)
        observations.append(observation)

    if object_paths:
        if len(object_paths) != 2 or not second_auth:
            raise ValueError("BOLA verification needs exactly two owned object paths and a second test account")
        first_headers = auth["headers"]
        second_headers = second_auth["headers"]
        for path in object_paths:
            url = verify_exact_path(target, path)
            first = verify_get(url, addresses, first_headers)
            second = verify_get(url, addresses, second_headers)
            observations.append({
                "kind": "bola_object",
                "url": safe_url(url),
                "owner_status": first["status"],
                "other_account_status": second["status"],
                "potential_cross_account_access": second["status"] in {200, 201, 206},
                "same_body": first["body_sha256"] == second["body_sha256"],
            })
    return observations


def form_summary(html):
    parser = LoginPage()
    parser.feed(html)
    return [{
        "action": form["action"],
        "method": form["method"],
        "input_types": form["input_types"],
    } for form in parser.forms]


def same_authorized_site(source, destination):
    source_parts = urllib.parse.urlsplit(source)
    destination_parts = urllib.parse.urlsplit(destination)
    source_host = source_parts.hostname
    destination_host = destination_parts.hostname
    hosts_match = (
        source_host == destination_host
        or source_host == f"www.{destination_host}"
        or destination_host == f"www.{source_host}"
    )
    source_port = source_parts.port or (443 if source_parts.scheme == "https" else 80)
    destination_port = destination_parts.port or (443 if destination_parts.scheme == "https" else 80)
    secure_upgrade = (
        source_parts.scheme == "http"
        and destination_parts.scheme == "https"
        and source_port == 80
        and destination_port == 443
    )
    return (
        hosts_match
        and not (source_parts.scheme == "https" and destination_parts.scheme == "http")
        and (source_port == destination_port or secure_upgrade)
    )


def canonical_redirect_target(target, fetch=_read_public_url, validate_target=external_target):
    current = target
    redirects = []
    for _ in range(5):
        _, metadata = fetch(current, 8)
        status = int(metadata["status"])
        location = metadata.get("location")
        if status not in {301, 302, 303, 307, 308} or not location:
            return current, redirects
        try:
            destination = normalize_url(urllib.parse.urljoin(current, location))
        except ValueError as exc:
            raise ValueError("DAST redirect target is invalid") from exc
        if not same_authorized_site(current, destination):
            raise ValueError("DAST redirect leaves the authorized host or www alias")
        if destination in redirects or destination == current:
            raise ValueError("DAST redirect loop detected")
        destination = validate_target(destination)
        redirects.append(destination)
        current = destination
    raise ValueError("DAST redirect chain exceeded 5 hops")


def target_addresses(target):
    asset = resolve_host(urllib.parse.urlsplit(target).hostname, ["dast_preflight"])
    if asset["dns_error"]:
        raise ValueError("DAST target could not be resolved")
    if not asset["addresses"] or asset["excluded_addresses"]:
        raise ValueError("DAST target must resolve only to globally routable addresses")
    return asset["addresses"]


def run_external(target, addresses, max_requests, seconds, report):
    prefix = "srfc-zap-" + secrets.token_hex(5)
    container = None
    key = secrets.token_urlsafe(32)
    dast = report["dast"]
    rules = BROAD_RULES
    started = None
    baseline_messages = 0

    try:
        inspected = json.loads(docker("image", "inspect", ZAP_IMAGE))[0]
        dast["images"] = {ZAP_IMAGE: {"id": inspected["Id"], "digests": inspected.get("RepoDigests", [])}}
        container = prefix + "-scan"
        host = urllib.parse.urlsplit(target).hostname
        pinned_hosts = [
            item
            for address in addresses
            for item in ("--add-host", f"{host}:{address}")
        ]
        docker(
            "run", "-d", "--name", container, "--label", f"srfc.zap={prefix}",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=2048",
            "--memory=3g", "--cpus=1", *pinned_hosts, ZAP_IMAGE, "/zap/zap.sh", "-daemon",
            "-host", "127.0.0.1", "-port", "8080",
            "-config", f"api.key={key}", "-config", "api.addrs.addr.name=127.0.0.1",
            "-config", "api.addrs.addr.regex=false", "-config", "start.checkForUpdates=false",
            "-config", "start.checkAddonUpdates=false",
        )
        assert_unpublishable(container)
        ready_deadline = time.monotonic() + 150
        while True:
            try:
                version = api(container, key, "core", "view", "version")["version"]
                break
            except (OSError, ValueError, RuntimeError):
                if time.monotonic() >= ready_deadline:
                    raise RuntimeError("ZAP did not become ready within 150 seconds")
                time.sleep(2)
        context, selected_rules, passive = configure_zap(
            container, key, rules, True, seconds, target=target, guarded=False
        )
        dast["engine"] = {
            "name": "OWASP ZAP", "version": version, "rules": selected_rules, "passive": passive,
        }
        if not passive:
            report["warnings"].append("Passive scanners were not enabled; header and cookie checks may be missing")

        discovery_pages = min(40, max(20, max_requests // 8))
        discovery_seconds = min(90, max(30, seconds // 3))
        site = discover_site(target, max_pages=discovery_pages, seconds=discovery_seconds)
        candidate_urls = site.pop("_candidate_urls", [])
        site["note"] = "The scanner is restricted to the exact authorized origin. Payloads are not stored."
        report["web"] = {"sites": [site], "javascript": True, "requests": site["requests"]}
        baseline_messages = zap_message_count(container, key, target)
        api(container, key, "core", "action", "accessUrl", url=target, followRedirects="false")

        def seed_rank(url):
            parts = urllib.parse.urlsplit(url)
            path = parts.path.lower()
            score = 0
            if parts.query:
                score -= 100
            for term in ("login", "signin", "register", "signup", "search", "checkout", "cart"):
                if term in path:
                    score -= 50
            for term in ("template", "api", "account", "customer", "session"):
                if term in path:
                    score -= 30
            if path.endswith((".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2")):
                score += 1000
            return (score, len(path), path)

        seed_limit = min(60, max(1, max_requests // 5))
        seed_urls = sorted(set(candidate_urls + [
            form["action"] for form in site.get("logins", []) if form.get("action")
        ]), key=seed_rank)[:seed_limit]
        seeded = 0
        for url in seed_urls:
            try:
                if origin(url) != origin(target):
                    continue
                if FORBIDDEN_AUTH_PATH.search(urllib.parse.urlsplit(url).path):
                    continue
                api(
                    container, key, "core", "action", "accessUrl",
                    url=url, followRedirects="false",
                )
                seeded += 1
            except RuntimeError:
                report["warnings"].append(f"ZAP could not seed one same-origin URL ({seeded} seeded)")
        dast["coverage"] = {"seeded_urls": seeded, "candidate_urls": len(candidate_urls)}
        started = time.monotonic()
        deadline = started + seconds

        def room():
            try:
                used = zap_message_count(container, key, target) - baseline_messages
                return used < int(max_requests * 0.35) and time.monotonic() < deadline - 30
            except (RuntimeError, ValueError, KeyError):
                return time.monotonic() < deadline - 30

        discovered = discover(
            container, key, context, max_requests, deadline, report["warnings"], room=room, target=target
        )
        dast["coverage"].update(discovered)
        scan_id = None
        if time.monotonic() < deadline:
            scan_id = api(
                container, key, "ascan", "action", "scan", url=target, recurse="true",
                inScopeOnly="true", scanPolicyName="srfc-lab", method="GET", contextId=context,
            )["scan"]
        dast["status"] = "partial"
        while scan_id and time.monotonic() < deadline:
            used = zap_message_count(container, key, target) - baseline_messages
            if used >= max_requests:
                dast["stop_reason"] = "request_budget"
                break
            if int(api(container, key, "ascan", "view", "status", scanId=scan_id)["status"]) == 100:
                dast["status"] = "completed"
                break
            time.sleep(2)
        else:
            if scan_id:
                dast["stop_reason"] = "wall_clock_budget"
        if scan_id and dast["status"] != "completed":
            try:
                api(container, key, "ascan", "action", "stop", scanId=scan_id)
            except RuntimeError:
                report["warnings"].append("Could not confirm the active scanner stop")
        dast["alerts"], omitted = collect_alerts(
            container, key, selected_rules, allow_other=True, target=target
        )
        if omitted:
            dast["alerts_omitted"] = omitted
            report["warnings"].append(f"{omitted} additional scanner alerts omitted after deduplication")
        try:
            dast["requests"] = max(0, zap_message_count(container, key, target) - baseline_messages)
        except (RuntimeError, ValueError, KeyError):
            dast["requests"] = None
            report["warnings"].append("The scanner could not report its final request count")
        dast["seconds"] = round(time.monotonic() - started, 2)
        if dast["status"] != "completed":
            report["warnings"].append("DAST stopped at its budget; coverage is incomplete")
    finally:
        if container:
            try:
                docker("rm", "-f", container)
                dast["cleanup"] = "completed"
            except RuntimeError:
                dast["cleanup"] = "failed"
                report["warnings"].append("Could not remove the exact ZAP container")


def zap_main(argv=None):
    parser = argparse.ArgumentParser(
        prog="srfc zap",
        description="ZAP against one explicitly authorized public HTTP(S) origin.",
    )
    parser.add_argument("url", help="Exact public HTTP(S) seed URL")
    parser.add_argument("--authorized", action="store_true", help="Confirm permission to actively assess this origin")
    parser.add_argument("--profile", choices=["broad"], default="broad")
    parser.add_argument("--max-requests", type=int, default=300)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("-o", "--output", type=Path, default=Path("srfc-zap-report"))
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("--authorized is required; scan only an origin you own or may assess")
    if not 50 <= args.max_requests <= 2000:
        parser.error("--max-requests must be between 50 and 2000")
    if not 60 <= args.seconds <= 900:
        parser.error("--seconds must be between 60 and 900")
    try:
        target = external_target(args.url)
        requested_target = target
        target, redirect_chain = canonical_redirect_target(target)
        addresses = target_addresses(target)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    timestamp = datetime.now(timezone.utc).isoformat()
    host = urllib.parse.urlsplit(target).hostname
    report = {
        "schema_version": 1, "started_at": timestamp, "finished_at": timestamp,
        "scope": {
            "seeds": [host], "active": True, "dast_target": safe_url(target), "external_dast": True,
            "requested_dast_target": safe_url(requested_target),
            "redirect_chain": [safe_url(url) for url in redirect_chain],
        },
        "summary": {"candidates": 0, "hosts_with_public_addresses": 0, "open_tcp_endpoints": 0,
                    "tcp_endpoints_checked": 0, "deferred_hosts": 0},
        "assets": [], "ip_inventory": [], "dns_records": [], "deferred_candidates": [], "sources": [],
        "warnings": [], "limitations": [
            "DAST is restricted to the exact effective origin, including a same-host HTTPS or www alias redirect.",
            "The public target must resolve only to globally routable addresses.",
            "No authenticated account is configured; anonymous coverage does not establish authenticated safety.",
            "Command execution, out-of-band callbacks, exploit confirmation and automatic form submission are not enabled.",
            "Authenticated workflows, anti-automation controls and client-only business logic may not be covered.",
            "Scanner alerts require independent validation; absence of alerts does not establish safety.",
            "Raw bodies, credentials, cookies, payloads and query values are omitted from evidence.",
        ],
        "dast": {
            "profile": args.profile, "target": safe_url(target), "status": "not_started", "alerts": [],
            "limits": {"max_requests": args.max_requests, "seconds": args.seconds},
        },
    }
    code = 0
    try:
        run_external(target, addresses, args.max_requests, args.seconds, report)
    except KeyboardInterrupt:
        report["warnings"].append("External DAST interrupted")
        report["dast"]["status"] = "interrupted"
        code = 130
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        report["warnings"].append(f"External DAST failed ({type(exc).__name__}); no complete coverage.")
        if isinstance(exc, RuntimeError):
            report["warnings"].append(str(exc))
        report["dast"]["status"] = "failed"
        code = 1
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    save_reports(report, args.output)
    print(f"HTML: {args.output / 'report.html'}")
    print(f"DAST: {report['dast']['status']}; {len(report['dast']['alerts'])} unverified scanner alert(s)")
    for warning in report["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    return code or (2 if report["warnings"] else 0)


def verify_main(argv=None):
    parser = argparse.ArgumentParser(
        prog="srfc verify",
        description="Safe GET-only verification of explicit authorized paths.",
    )
    parser.add_argument("url", help="Exact public HTTP(S) origin")
    parser.add_argument("--authorized", action="store_true", help="Confirm permission to verify the exact origin")
    parser.add_argument("--path", action="append", required=True, help="Absolute path to verify; repeat up to 5")
    parser.add_argument(
        "--session-file", type=Path,
        help="Private 0600 JSON profile for an existing non-production test account",
    )
    parser.add_argument(
        "--second-session-file", type=Path,
        help="Second private test account used only for explicit owned-object BOLA comparison",
    )
    parser.add_argument(
        "--object-path", action="append", default=[],
        help="Owned object path for BOLA comparison; requires exactly two paths and a second account",
    )
    parser.add_argument("-o", "--output", type=Path, default=Path("srfc-verify-report"))
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("--authorized is required; verify only an origin you own or may assess")
    if not 1 <= len(args.path) <= 5:
        parser.error("--path may be specified 1-5 times")
    try:
        target = external_target(args.url)
        addresses = target_addresses(target)
        paths = [verify_exact_path(target, item) for item in args.path]
        auth = load_auth_profile(args.session_file, target) if args.session_file else None
        second_auth = load_auth_profile(
            args.second_session_file, target
        ) if args.second_session_file else None
        if args.second_session_file and not auth:
            raise ValueError("--second-session-file requires --session-file")
        if args.object_path and (not auth or not second_auth):
            raise ValueError("--object-path requires --session-file and --second-session-file")
        if args.object_path and len(args.object_path) != 2:
            raise ValueError("--object-path must be specified exactly twice")
        if auth:
            validate_auth_profile(auth, addresses)
        if second_auth:
            validate_auth_profile(second_auth, addresses)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    timestamp = datetime.now(timezone.utc).isoformat()
    report = {
        "schema_version": 1, "started_at": timestamp, "finished_at": timestamp,
        "scope": {
            "seeds": [urllib.parse.urlsplit(target).hostname],
            "active": True, "verification": True, "verify_target": safe_url(target),
            "paths": [safe_url(path) for path in paths],
            "authenticated": bool(auth),
        },
        "summary": {"candidates": 0, "hosts_with_public_addresses": 1, "open_tcp_endpoints": 0,
                    "tcp_endpoints_checked": 0, "deferred_hosts": 0},
        "assets": [], "ip_inventory": [], "dns_records": [], "deferred_candidates": [], "sources": [],
        "warnings": [], "limitations": [
            "Safe manual verification uses at most two GET requests per explicit path; redirects are not followed.",
            "No POST, query string, JavaScript, form submission, credential entry, or state-changing route is used.",
            "Cookie values and response bodies are not retained; only names, attributes and response hashes are recorded.",
            "A stable missing header or insecure cookie is an observation, not a complete exploit or business impact assessment.",
        ],
        "verification": {
            "status": "not_started", "observations": [],
            "authentication": {
                "enabled": bool(auth),
                "profile": auth["name"] if auth else None,
                "headers": sorted(auth["headers"]) if auth else [],
                "validated": bool(auth),
                "credentials_in_report": False,
                "second_account": bool(second_auth),
            },
        },
    }
    code = 0
    try:
        report["verification"]["observations"] = verify_target(target, addresses, args.path, auth)
        if auth and (
            auth.get("verification") or args.object_path
        ):
            report["verification"]["auth_surface_observations"] = verify_auth_surfaces(
                target, addresses, auth, args.object_path, second_auth
            )
        report["verification"]["status"] = "completed"
        if auth:
            validate_auth_profile(auth, addresses)
            report["verification"]["authentication"]["validated_after_scan"] = True
        if second_auth:
            validate_auth_profile(second_auth, addresses)
    except KeyboardInterrupt:
        report["warnings"].append("Verification interrupted")
        report["verification"]["status"] = "interrupted"
        code = 130
    except (OSError, ValueError, RuntimeError) as exc:
        report["warnings"].append(str(exc))
        report["verification"]["status"] = "failed"
        if auth:
            report["verification"]["authentication"]["validated_after_scan"] = False
        code = 1
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    save_reports(report, args.output)
    print(f"HTML: {args.output / 'report.html'}")
    print(f"JSON: {args.output / 'report.json'}")
    print(f"Verify: {report['verification']['status']}")
    for warning in report["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    return code or (2 if report["warnings"] else 0)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="srfc lab", description="DAST only against a disposable isolated Juice Shop.")
    parser.add_argument("--authorized", action="store_true", help="Explicitly authorize attack probes in the local lab")
    parser.add_argument("--profile", required=True, choices=["sqli", "reflected-xss", "sqli-xss", "broad"])
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--seconds", type=int)
    parser.add_argument("-o", "--output", type=Path, default=Path("srfc-lab-report"))
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("--authorized is required independently of inventory/Nmap authorization")
    if args.profile == "broad":
        args.max_requests = 800 if args.max_requests is None else args.max_requests
        args.seconds = 600 if args.seconds is None else args.seconds
        if not 50 <= args.max_requests <= 2000 or not 120 <= args.seconds <= 900:
            parser.error("Broad lab coverage uses 50-2000 requests and 120-900 seconds")
    else:
        args.max_requests = 120 if args.max_requests is None else args.max_requests
        args.seconds = 60 if args.seconds is None else args.seconds
        if not 10 <= args.max_requests <= 300 or not 10 <= args.seconds <= 180:
            parser.error("Use 10-300 requests and 10-180 seconds")
    timestamp = datetime.now(timezone.utc).isoformat()
    report = {
        "schema_version": 1, "started_at": timestamp, "finished_at": timestamp,
        "scope": {"seeds": ["juice.lab"], "active": True, "lab": True},
        "summary": {"candidates": 0, "hosts_with_public_addresses": 0, "open_tcp_endpoints": 0,
                    "tcp_endpoints_checked": 0, "deferred_hosts": 0},
        "assets": [], "ip_inventory": [], "dns_records": [], "deferred_candidates": [], "sources": [],
        "warnings": [], "limitations": [
            "Disposable local lab only; no external hosts or origin-IP discovery.",
            (
                "Broad profile crawls same-origin Juice Shop and runs in-band rules plus passive checks. "
                "Command execution, out-of-band callbacks, and exploit confirmation are not enabled."
                if args.profile == "broad" else
                "Only the Juice Shop search GET endpoint is actively tested; no auth, POST, payment, upload or mutation."
            ),
            (
                "A browser spider may run inside the lab. Authenticated business-logic issues and client-only flows can still be missed."
                if args.profile == "broad" else
                "No JavaScript execution: SPA login forms and DOM-based XSS are not covered."
            ),
            "Scanner alerts require independent validation; absence of alerts does not establish safety.",
            "This is not a complete Juice Shop challenge solver and does not extract flags or credentials.",
            "Raw bodies, credentials, cookies, payloads and query values are omitted from evidence.",
        ],
        "dast": {"profile": args.profile, "status": "not_started", "alerts": [],
                 "limits": {"max_requests": args.max_requests, "seconds": args.seconds, "requests_per_second": 2}},
    }
    code = 0
    try:
        run_lab(args.profile, args.max_requests, args.seconds, report)
    except KeyboardInterrupt:
        report["warnings"].append("Local DAST interrupted")
        report["dast"]["status"] = "interrupted"
        code = 130
    except (RuntimeError, OSError, ValueError, KeyError) as exc:
        report["warnings"].append(f"Local DAST failed ({type(exc).__name__}); no complete coverage.")
        if isinstance(exc, RuntimeError):
            report["warnings"].append(str(exc))
        report["dast"]["status"] = "failed"
        code = 1
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    save_reports(report, args.output)
    print(f"HTML: {args.output / 'report.html'}")
    print(f"DAST: {report['dast']['status']}; {len(report['dast']['alerts'])} unverified scanner alert(s)")
    for warning in report["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    return code or (2 if report["warnings"] else 0)
